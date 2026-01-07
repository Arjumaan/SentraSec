# Trained Models Directory

This directory contains trained ML models for threat detection.

## Model Types

### 1. Supervised Classification Models
- `random_forest_classifier.pkl` - Random Forest for attack classification
- `xgboost_classifier.pkl` - XGBoost for attack classification

### 2. Anomaly Detection Models
- `isolation_forest.pkl` - Isolation Forest for outlier detection
- `autoencoder.h5` - Autoencoder for reconstruction-based detection

### 3. UEBA Models
- `user_baseline.pkl` - User behavior baseline models

## Model Training

Models should be retrained periodically with new data:
- Supervised models: Monthly
- Anomaly models: Weekly
- UEBA baselines: Continuous learning

## Model Versioning

Use semantic versioning for models:
- `model_v1.0.0.pkl` - Major.Minor.Patch

## Note

Model files are excluded from git due to size.
Train models using the `ml/train.py` script.
