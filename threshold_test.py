
import pandas as pd

data = pd.read_csv("evaluation_results.csv")

actual = data["actual_label"]

print("===== THRESHOLD COMPARISON =====")
print("기준 | 정확도 | 정밀도 | 재현율 | F1-score | 오탐률")

for threshold in [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55]:
    predicted = (data["risk_score"] >= threshold).astype(int)

    tp = ((actual == 1) & (predicted == 1)).sum()
    tn = ((actual == 0) & (predicted == 0)).sum()
    fp = ((actual == 0) & (predicted == 1)).sum()
    fn = ((actual == 1) & (predicted == 0)).sum()

    accuracy = (tp + tn) / len(data)
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )
    fpr = fp / (fp + tn) if fp + tn else 0

    print(
        f"{threshold:>2}점 | "
        f"{accuracy * 100:6.2f}% | "
        f"{precision * 100:6.2f}% | "
        f"{recall * 100:6.2f}% | "
        f"{f1 * 100:6.2f}% | "
        f"{fpr * 100:6.2f}%"
    )
