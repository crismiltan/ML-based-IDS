"""Graphical interface. Run it from the repository: streamlit run src/app.py"""

from pathlib import Path

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

from ml_ids.cli import load_rows
from ml_ids.detector import RULES, Detector, to_matrix
from ml_ids.pcap import newest_capture

MODEL = Path(__file__).parents[1] / "models" / "cicids2017_monday.joblib"
GNS3 = Path.home() / "GNS3" / "projects"
LOCAL = ("localhost", "127.0.0.1", "::1")
NORMAL, ALERT, INK = "#9aa0a6", "#ec4647", "#666666"
REASONS = {
    "flows_per_second": "abre muchas conexiones",
    "distinct_ports": "toca muchos puertos",
    "distinct_hosts": "contacta con muchos equipos",
    "max_ports_per_host": "prueba muchos puertos de un equipo",
    "distinct_protocols": "usa muchos protocolos",
    "unanswered_ratio": "conexiones sin respuesta",
    "reset_ratio": "conexiones rechazadas",
    "odd_start_ratio": "conexiones que empiezan de forma rara",
    "udp_ratio": "proporción de UDP poco habitual",
    "packets_per_flow": "paquetes por conexión poco habituales",
    "bytes_per_flow": "bytes por conexión poco habituales",
    "received_per_second": "recibe muchas conexiones",
    "distinct_sources": "lo contactan muchos equipos",
}
RULE_NAMES = dict(
    zip(RULES, ("puertos", "conexiones fallidas", "protocolos", "conexiones recibidas"))
)


def find_capture(text: str) -> Path | None:
    """Accept a file, or a folder: then use its most recent capture."""
    path = Path(text.strip().strip("'\"")).expanduser()
    if path.is_dir():
        return newest_capture(path)
    return path if path.is_file() else None


@st.cache_resource
def load_model(path: str, modified: float) -> Detector:
    return Detector.load(Path(path))


@st.cache_data(max_entries=3, show_spinner="Analizando la captura…")
def analyse(capture: str, size: int, modified: float, model: str, model_modified: float):
    """Return one row per host and window. The extra arguments keep the cache honest."""
    detector = load_model(model, model_modified)
    rows = load_rows(Path(capture), detector.window_seconds, detector.all_hosts)
    if not rows:
        return pd.DataFrame()
    matrix = to_matrix(rows)
    rules = detector.rule_alerts(matrix)
    alerts = detector.model_alerts(matrix)
    return pd.DataFrame(
        {
            "Hora": pd.to_datetime([int(r["window_start"]) for r in rows], unit="s", utc=True),
            "Equipo": [r["src"] for r in rows],
            "Anomalía": detector.model_scores(matrix)["knn"],
            "kNN": alerts["knn"],
            "Isolation Forest": alerts["forest"],
            "Reglas": rules.any(axis=1),
            "Motivo principal": [REASONS[name] for name in detector.main_feature(matrix)],
            "Reglas activadas": [
                ", ".join(RULE_NAMES[n] for n, hit in zip(RULES, row) if hit) for row in rules
            ],
        }
    )


def chart(table: pd.DataFrame, limit: float) -> alt.LayerChart:
    # Thousands of normal points add nothing: keep every alert and a sample of the rest.
    quiet = table[~table["Aviso"]]
    shown = pd.concat([table[table["Aviso"]], quiet.sample(min(len(quiet), 3000), random_state=0)])
    shown = shown.assign(Estado=np.where(shown["Aviso"], "Aviso", "Normal"))
    points = (
        alt.Chart(shown)
        .mark_circle(size=70, opacity=0.75)
        .encode(
            x=alt.X("Hora:T", title=None, axis=alt.Axis(format="%H:%M", labelOverlap=True)),
            y=alt.Y("Anomalía:Q", title="Distancia a lo normal", scale=alt.Scale(type="symlog")),
            color=alt.Color(
                "Estado:N",
                scale=alt.Scale(domain=["Normal", "Aviso"], range=[NORMAL, ALERT]),
                legend=alt.Legend(title=None, orient="top"),
            ),
            tooltip=[
                alt.Tooltip("Hora:T", format="%H:%M:%S"),
                "Equipo",
                alt.Tooltip("Anomalía:Q", format=".2f"),
                "Motivo principal",
            ],
        )
    )
    line = alt.Chart(pd.DataFrame({"y": [limit]})).mark_rule(
        color=INK, strokeDash=[6, 4], strokeWidth=1.5
    )
    return (line.encode(y="y:Q") + points).properties(height=320)


def show(source: str, model: str, methods: list[str]) -> None:
    capture = find_capture(source)
    if capture is None:
        st.info("Escribe la ruta de una captura, o de una carpeta que contenga alguna.")
        return
    model_path = Path(model.strip()).expanduser()
    if not model_path.is_file():
        st.error(f"No encuentro el modelo: {model_path}")
        return
    info, model_modified = capture.stat(), model_path.stat().st_mtime
    try:
        detector = load_model(str(model_path), model_modified)
        table = analyse(
            str(capture), info.st_size, info.st_mtime, str(model_path), model_modified
        )
    except (OSError, ValueError) as error:
        st.error(f"No he podido analizar {capture.name}: {error}")
        return
    st.caption(f"Captura: `{capture}`")
    if table.empty:
        st.info("La captura todavía no tiene tráfico IP.")
        return

    # The chart uses the browser's time zone, so the table must use it too.
    table = table.assign(Hora=table["Hora"].dt.tz_convert(st.context.timezone or "UTC"))
    table = table.assign(Aviso=table[methods].any(axis=1) if methods else False)
    alerts = table[table["Aviso"]].sort_values("Hora", ascending=False)
    columns = st.columns(3)
    columns[0].metric("Equipos vistos", table["Equipo"].nunique())
    columns[1].metric("Equipos con avisos", alerts["Equipo"].nunique())
    columns[2].metric("Avisos", len(alerts))

    st.subheader("Comportamiento de los equipos")
    st.caption(
        f"Cada punto es un equipo durante {detector.window_seconds} segundos. "
        "La línea discontinua es el límite de kNN."
    )
    st.altair_chart(chart(table, detector.model_thresholds["knn"]))

    st.subheader("Avisos")
    if alerts.empty:
        st.success("Ningún aviso en esta captura.")
        return
    st.dataframe(
        alerts.drop(columns="Aviso"),
        hide_index=True,
        column_config={
            "Hora": st.column_config.DatetimeColumn(format="DD/MM/YYYY HH:mm:ss"),
            "Anomalía": st.column_config.NumberColumn(format="%.2f"),
        },
    )


def main() -> None:
    st.set_page_config(page_title="IDS basado en anomalías", page_icon="🛡️", layout="wide")
    st.title("IDS basado en anomalías")
    # It can open any file of this computer, so it must not be reachable from the network.
    if st.get_option("server.address") not in LOCAL:
        st.error(
            "Por seguridad, la interfaz solo funciona en este equipo. Ábrela desde la carpeta "
            "del repositorio, o añade `--server.address localhost`."
        )
        st.stop()
    with st.sidebar:
        source = st.text_input(
            "Captura o carpeta",
            value=str(GNS3) if GNS3.is_dir() else "",
            help="Si es una carpeta, se usa su captura más reciente.",
        )
        methods = st.multiselect(
            "Avisar si lo detecta", ["kNN", "Reglas", "Isolation Forest"], default=["kNN", "Reglas"]
        )
        live = st.toggle("Actualizar cada 10 segundos", help="Para capturas que siguen creciendo.")
        model = st.text_input(
            "Modelo",
            value=str(MODEL),
            help="Abre solo modelos de confianza: pueden ejecutar código.",
        )
    st.fragment(run_every=10 if live else None)(show)(source, model, methods)


main()
