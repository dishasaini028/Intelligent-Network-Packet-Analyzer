from sklearn.ensemble import IsolationForest

def ml_detect(features):
    ips, X = [], []
    for ip, d in features.items():
        ips.append(ip)
        X.append([d["count"], len(d["ports"]), len(d["protocols"])])

    model = IsolationForest(contamination=0.2, random_state=42)
    preds = model.fit_predict(X)

    return {ips[i]: (preds[i] == -1) for i in range(len(ips))}
