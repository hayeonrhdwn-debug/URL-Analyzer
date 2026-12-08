
from pathlib import Path

import pandas as pd

from data_loader import load_dataset
from url_analyzer import analyze_url, normalize_url


BASE_DIR = Path(__file__).resolve().parent
RESULT_PATH = BASE_DIR / "evaluation_results.csv"

TEST_RATIO = 0.2
RANDOM_STATE = 42


def split_dataset(dataset):
    dataset = dataset.dropna(
        subset=["original_url", "normalized_url", "label"]
    ).copy()

    dataset["original_url"] = dataset["original_url"].astype(str)
    dataset["normalized_url"] = dataset["normalized_url"].astype(str)

    dataset = dataset[
        (dataset["original_url"].str.strip() != "")
        & (dataset["normalized_url"].str.strip() != "")
        & (dataset["label"].isin([0, 1]))
    ]

    dataset = dataset.drop_duplicates(
        subset=["normalized_url"]
    ).reset_index(drop=True)

    test_parts = []

    for _, group in dataset.groupby("label"):
        test_count = max(1, round(len(group) * TEST_RATIO))

        test_parts.append(
            group.sample(
                n=test_count,
                random_state=RANDOM_STATE
            )
        )

    test_data = pd.concat(test_parts).sort_index()
    train_data = dataset.drop(index=test_data.index)

    return train_data, test_data


def calculate_metrics(actual, predicted):
    actual = pd.Series(actual).astype(int)
    predicted = pd.Series(predicted).astype(int)

    tp = int(((actual == 1) & (predicted == 1)).sum())
    tn = int(((actual == 0) & (predicted == 0)).sum())
    fp = int(((actual == 0) & (predicted == 1)).sum())
    fn = int(((actual == 1) & (predicted == 0)).sum())

    total = tp + tn + fp + fn

    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )
    fpr = fp / (fp + tn) if fp + tn else 0

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn
    }


def evaluate_dataset(train_data, test_data):
    reference_index = train_data.set_index(
        "normalized_url",
        drop=False
    )

    empty_reference = train_data.iloc[0:0]

    results = []

    for index, row in enumerate(test_data.itertuples(index=False), start=1):
        url = row.original_url

        try:
            normalized = normalize_url(url)

            if normalized in reference_index.index:
                matched_data = reference_index.loc[[normalized]]
            else:
                matched_data = empty_reference

        except ValueError:
            matched_data = empty_reference

        result = analyze_url(
            url,
            dataset=matched_data
        )

        predicted_label = (
            1 if result["status"] in ["악성", "의심"] else 0
        )

        results.append({
            "original_url": url,
            "actual_label": int(row.label),
            "predicted_label": predicted_label,
            "status": result["status"],
            "risk_score": result["risk_score"],
            "source": result["source"],
            "reasons": " / ".join(result["reasons"])
        })

        if index % 5000 == 0:
            print(f"평가 진행: {index:,} / {len(test_data):,}")

    return pd.DataFrame(results)


def main():
    print("===== URL 탐지 성능 평가 시작 =====")

    dataset = load_dataset()

    train_data, test_data = split_dataset(dataset)

    print(f"\n전체 데이터: {len(train_data) + len(test_data):,}")
    print(f"참조 데이터: {len(train_data):,}")
    print(f"평가 데이터: {len(test_data):,}")

    print("\n===== 평가 데이터 구성 =====")
    print(test_data["label"].value_counts().sort_index())

    results = evaluate_dataset(
        train_data,
        test_data
    )

    metrics = calculate_metrics(
        results["actual_label"],
        results["predicted_label"]
    )

    print("\n===== PERFORMANCE METRICS =====")
    print(f"Accuracy:  {metrics['accuracy']:.4f} ({metrics['accuracy'] * 100:.2f}%)")
    print(f"Precision: {metrics['precision']:.4f} ({metrics['precision'] * 100:.2f}%)")
    print(f"Recall:    {metrics['recall']:.4f} ({metrics['recall'] * 100:.2f}%)")
    print(f"F1-score:  {metrics['f1_score']:.4f} ({metrics['f1_score'] * 100:.2f}%)")
    print(f"FPR:       {metrics['false_positive_rate']:.4f} ({metrics['false_positive_rate'] * 100:.2f}%)")

    print("\n===== CONFUSION MATRIX =====")
    print("                 예측 정상   예측 악성/의심")
    print(f"실제 정상 후보       {metrics['tn']:>8,}   {metrics['fp']:>8,}")
    print(f"실제 악성           {metrics['fn']:>8,}   {metrics['tp']:>8,}")

    print("\n===== STATUS DISTRIBUTION =====")
    print(results["status"].value_counts())

    results.to_csv(
        RESULT_PATH,
        index=False,
        encoding="utf-8-sig"
    )

    print(f"\n평가 결과 저장 완료: {RESULT_PATH}")
    print("\n주의: 정상 후보 데이터는 검증된 안전 URL이 아닙니다.")
    print("악성/의심을 양성 예측으로 계산했습니다.")


if __name__ == "__main__":
    main()
