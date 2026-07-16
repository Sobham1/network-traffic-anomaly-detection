"""
Two anomaly detection models trained on normal network traffic.

1. Isolation Forest  (sklearn) — tree-based, very fast
2. Autoencoder       (Keras)   — neural network, learns traffic patterns
"""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers

from ml.data_generator import generate_packet, packets_to_matrix, FEATURES


# ── Isolation Forest ──────────────────────────────────────────────────────────

class IForestModel:
    def __init__(self):
        self.model = IsolationForest(
            n_estimators=100,       # 100 trees in the forest
            contamination=0.08,     # we expect ~8% anomalies
            random_state=42
        )
        self.scaler = StandardScaler()
        self.trained = False

    def train(self, normal_data: np.ndarray):
        """Train on normal traffic only."""
        X = self.scaler.fit_transform(normal_data)
        self.model.fit(X)
        self.trained = True
        print(f"[IForest] Trained on {len(normal_data)} normal packets.")

    def score(self, X: np.ndarray) -> np.ndarray:
        """
        Returns anomaly scores in [0, 1] using a sigmoid transform.

        sklearn decision_function returns:
          positive → normal (inlier)
          negative → anomaly (outlier)

        Sigmoid of (-raw * 10) maps this to [0,1] cleanly:
          strong anomaly  (raw ≈ -0.3) → score ≈ 0.95
          borderline      (raw ≈  0.0) → score ≈ 0.50
          clearly normal  (raw ≈ +0.2) → score ≈ 0.12

        Works correctly for ANY batch size including a single packet.
        """
        X_scaled = self.scaler.transform(X)
        raw = self.model.decision_function(X_scaled)
        scores = 1.0 / (1.0 + np.exp(raw * 10))   # sigmoid
        return np.clip(scores, 0.0, 1.0)


# ── Autoencoder ───────────────────────────────────────────────────────────────

class AutoencoderModel:
    def __init__(self, input_dim=8):
        self.input_dim = input_dim
        self.scaler = StandardScaler()
        self.model = self._build(input_dim)
        self.trained = False
        # Track max reconstruction error seen during training (for normalising)
        self.max_error = 1.0

    def _build(self, dim):
        """
        Simple symmetric autoencoder:
        Input(8) → 6 → 3 [bottleneck] → 6 → Output(8)
        """
        inputs = keras.Input(shape=(dim,))

        # Encoder — compress
        x = layers.Dense(6, activation="relu")(inputs)
        encoded = layers.Dense(3, activation="relu")(x)   # bottleneck

        # Decoder — reconstruct
        x = layers.Dense(6, activation="relu")(encoded)
        decoded = layers.Dense(dim, activation="linear")(x)

        model = keras.Model(inputs, decoded, name="autoencoder")
        model.compile(optimizer="adam", loss="mse")
        return model

    def train(self, normal_data: np.ndarray, epochs=60, batch_size=32):
        """Train only on normal traffic so the model learns 'normal'."""
        X = self.scaler.fit_transform(normal_data)
        self.model.fit(
            X, X,                        # input = output (reconstruction)
            epochs=epochs,
            batch_size=batch_size,
            validation_split=0.1,
            verbose=0,                   # silent training
            shuffle=True
        )
        # Record the max reconstruction error on training data
        preds = self.model.predict(X, verbose=0)
        errors = np.mean((X - preds) ** 2, axis=1)
        self.max_error = float(errors.max()) * 2  # headroom — anomalies score much higher
        self.trained = True
        print(f"[Autoencoder] Trained. Max normal error: {self.max_error:.4f}")

    def score(self, X: np.ndarray) -> np.ndarray:
        """
        Returns anomaly scores in [0, 1].
        High reconstruction error → the model couldn't rebuild this packet → anomaly.
        """
        X_scaled = self.scaler.transform(X)
        preds = self.model.predict(X_scaled, verbose=0)
        errors = np.mean((X_scaled - preds) ** 2, axis=1)
        # Clip and normalise to [0, 1] using the training max error
        clipped = np.clip(errors, 0, self.max_error)
        return clipped / self.max_error


# ── Combined detector ─────────────────────────────────────────────────────────

class AnomalyDetector:
    def __init__(self):
        self.iforest = IForestModel()
        self.autoencoder = AutoencoderModel(input_dim=len(FEATURES))

    def train(self, n_normal=2000):
        """
        Generate n_normal purely normal packets and train both models on them.
        Called once at Flask startup.
        """
        print(f"[AnomalyDetector] Generating {n_normal} normal training packets...")
        normal_packets = [generate_packet(force_anomaly=False) for _ in range(n_normal)]
        X_normal = packets_to_matrix(normal_packets)

        self.iforest.train(X_normal)
        self.autoencoder.train(X_normal, epochs=60)
        print("[AnomalyDetector] Both models ready.")

    def score_packets(self, packets: list) -> list:
        """
        Score a list of packet dicts.
        Adds 'iforest_score' and 'ae_score' (both 0–1) to each packet.
        """
        if not packets:
            return []

        X = packets_to_matrix(packets)
        if_scores = self.iforest.score(X)
        ae_scores  = self.autoencoder.score(X)

        result = []
        for i, pkt in enumerate(packets):
            p = dict(pkt)
            p["id"]            = i
            p["iforest_score"] = round(float(if_scores[i]), 4)
            p["ae_score"]      = round(float(ae_scores[i]),  4)
            result.append(p)

        return result