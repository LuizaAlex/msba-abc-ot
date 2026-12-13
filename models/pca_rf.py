# models/pca_rf.py
# Scope: the classifier used by every strategy. StandardScaler -> PCA(n_components) -> RandomForest (300 trees, balanced class weights).
# Provides the class probabilities p_ik (predict_proba) and the Shannon entropy u_i = -sum_k p_ik ln p_ik used as the uncertainty term.
import numpy as np
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.ensemble import RandomForestClassifier

def make_pca_rf_model(n_components: int, seed: int) -> Pipeline:
    """
    PCA + Random Forest pipeline.
    - Standardize features
    - Reduce dimensionality with PCA
    - Classify vulnerability with RF
    """
    return Pipeline([
        ("scaler", StandardScaler()),
        ("pca", PCA(n_components=n_components, random_state=seed)),
        ("rf", RandomForestClassifier(
            n_estimators=300,
            random_state=seed,
            n_jobs=-1,
            class_weight="balanced"
        )),
    ])

def uncertainty_entropy(proba: np.ndarray) -> np.ndarray:
    """
    Shannon entropy for binary OR multiclass.
    proba shape:
      - (n, 2) for binary
      - (n, k) for multiclass
    """
    eps = 1e-9
    p = np.clip(proba, eps, 1.0)
    return -(p * np.log(p)).sum(axis=1)
