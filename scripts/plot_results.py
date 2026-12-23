"""Draw the comparison chart. Needs the "plots" extra."""

import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import PathPatch
from matplotlib.path import Path as Shape

from ml_ids.detector import Detector
from ml_ids.evaluate import evaluate
from ml_ids.labels import Schedule

INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
COLORS = {"knn": "#257de0", "forest": "#f47230", "rules": "#00b894"}
GROUPS = (("sS", "sT", "sV", "sR"), ("ddos",), ("sU",), ("firewall_on",), ("sO",), ("botnet",))
TEXT = {
    "en": {
        "percent": "{:.0f}%",
        "thousands": ",",
        "groups": ("TCP scans", "DDoS", "UDP scan", "Behind firewall", "IP protocol scan", "Botnet"),
        "methods": {"knn": "k-nearest neighbours", "forest": "Isolation Forest", "rules": "Basic rules"},
        "title": "kNN sees the DDoS and the fast scans; nothing sees the botnet",
        "subtitle": "Share of 30-second attack windows detected (number of windows in brackets)",
    },
    "es": {
        "percent": "{:.0f} %",
        "thousands": ".",
        "groups": ("Escaneos TCP", "DDoS", "Escaneo UDP", "Con cortafuegos", "Protocolo IP", "Botnet"),
        "methods": {"knn": "k vecinos (kNN)", "forest": "Isolation Forest", "rules": "Reglas básicas"},
        "title": "kNN ve el DDoS y los escaneos rápidos; la botnet no la ve nadie",
        "subtitle": "Ventanas de ataque de 30 segundos detectadas (entre paréntesis, cuántas hay)",
    },
}


def read(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def bar(ax, y: float, start: float, end: float, height: float, color: str) -> None:
    """Draw a horizontal bar that is square at the baseline and rounded at its end."""
    to_data = ax.transData.inverted().transform
    (x0, y0), (x1, y1) = ax.transData.transform([(start, y - height / 2), (end, y + height / 2)])
    r = min(4 * ax.figure.dpi / 100, x1 - x0, abs(y1 - y0) / 2) * np.sign([1, y1 - y0])
    points = [
        (x0, y0), (x1 - r[0], y0), (x1, y0), (x1, y0 + r[1]),
        (x1, y1 - r[1]), (x1, y1), (x1 - r[0], y1), (x0, y1), (x0, y0),
    ]
    codes = [Shape.MOVETO, Shape.LINETO, Shape.CURVE3, Shape.CURVE3, Shape.LINETO,
             Shape.CURVE3, Shape.CURVE3, Shape.LINETO, Shape.CLOSEPOLY]
    ax.add_patch(PathPatch(Shape(to_data(points), codes), facecolor=color, linewidth=0, zorder=2))


def canvas(title: str, subtitle: str, names: list[str]):
    figure, ax = plt.subplots(figsize=(9, 5.4), dpi=200)
    figure.subplots_adjust(left=0.2, right=0.95, top=0.78, bottom=0.09)
    figure.text(0.03, 0.94, title, fontsize=14, fontweight="bold", color=INK, va="center")
    figure.text(0.03, 0.885, subtitle, fontsize=10, color=MUTED, va="center")
    ax.set_ylim(len(names) - 0.5, -0.5)
    ax.set_yticks(range(len(names)), names, color=INK, fontsize=10)
    ax.tick_params(length=0, colors=MUTED)
    ax.tick_params(axis="y", labelcolor=INK)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.spines[:].set_visible(False)
    return figure, ax


def plot_recall(results: list[dict], text: dict, target: Path) -> None:
    by_key = {(row["method"], row["scan"]): row for row in results}

    def windows(group: tuple[str, ...]) -> int:
        return sum(by_key["knn", scan]["windows"] for scan in group)

    def recall(method: str, group: tuple[str, ...]) -> float:
        found = sum(by_key[method, s]["recall"] * by_key[method, s]["windows"] for s in group)
        return found / windows(group)

    names = [
        f"{name} ({windows(group):,})".replace(",", text["thousands"])
        for name, group in zip(text["groups"], GROUPS)
    ]
    figure, ax = canvas(text["title"], text["subtitle"], names)
    ax.set_xlim(0, 1.08)
    ax.set_xticks(np.arange(0, 1.01, 0.25), [text["percent"].format(t) for t in range(0, 101, 25)])
    for i, group in enumerate(GROUPS):
        for method, offset in zip(COLORS, (-0.27, 0, 0.27)):
            value = recall(method, group)
            if value > 0.01:
                bar(ax, i + offset, 0, value, 0.24, COLORS[method])
            ax.text(
                value + 0.012, i + offset, text["percent"].format(value * 100),
                va="center", fontsize=8.5, color=INK,
            )
    handles = [plt.Rectangle((0, 0), 1, 1, color=color) for color in COLORS.values()]
    figure.legend(
        handles, [text["methods"][method] for method in COLORS], loc="center left",
        bbox_to_anchor=(0.02, 0.825), ncols=3, frameon=False, fontsize=10, labelcolor=INK,
        handlelength=1, handleheight=1,
    )
    figure.savefig(target)
    plt.close(figure)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("model", "table", "schedule", "folder"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    results = evaluate(Detector.load(args.model), read(args.table), Schedule.load(args.schedule))
    args.folder.mkdir(parents=True, exist_ok=True)
    for language, text in TEXT.items():
        plot_recall(results, text, args.folder / f"recall_{language}.png")


if __name__ == "__main__":
    main()
