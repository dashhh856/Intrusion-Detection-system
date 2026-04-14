from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib, pandas as pd, numpy as np

CICIDS_PATH    = "C:/Users/daksh/code/combined_cicids.csv"
MODEL_RF_PATH  = "model_rf.joblib"
MODEL_IF_PATH  = "model_if.joblib"
SCALER_PATH    = "scaler.joblib"
FEATURE_COLS   = ["Destination Port","Flow Duration","Total Fwd Packets",
                  "Total Backward Packets","Flow Bytes/s","Flow Packets/s",
                  "Fwd Packet Length Mean","Bwd Packet Length Mean",
                  "Flow IAT Mean","Packet Length Variance"]

df = pd.read_csv(CICIDS_PATH, low_memory=False)
df.columns = df.columns.str.strip()
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)
df['label'] = (df['Label'] != 'BENIGN').astype(int)

X = df[FEATURE_COLS].values
y = df['label'].values
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

scaler = StandardScaler()
X_train_s = scaler.fit_transform(X_train)
X_test_s  = scaler.transform(X_test)
joblib.dump(scaler, SCALER_PATH)

rf = RandomForestClassifier(n_estimators=100, max_depth=20,
     class_weight="balanced", n_jobs=-1, random_state=42)
rf.fit(X_train_s, y_train)
print(classification_report(y_test, rf.predict(X_test_s)))
joblib.dump(rf, MODEL_RF_PATH)

X_benign = X_train_s[y_train == 0]
iso = IsolationForest(n_estimators=100, contamination=0.01, random_state=42, n_jobs=-1)
iso.fit(X_benign)
joblib.dump(iso, MODEL_IF_PATH)
print("Training complete. Models saved.")


