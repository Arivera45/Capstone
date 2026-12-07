"""CVE explanation page. Forecasts stay the saved model numbers. Llama only explains them."""

import json
import urllib.error
import urllib.request

import pandas as pd
import streamlit as st

from cve_graph import neighborhood
from literature.retrieve import MODEL_NAME, retrieve_for_cve
from project_paths import DATA, MODELS, RESULTS, ROOT
from score_cve import known_cve, score_cve_id, score_record
LITERATURE_MODEL = "all-MiniLM-L6-v2"
OLLAMA = "http://localhost:11434/api/chat"

st.set_page_config(page_title="CVE explanation", layout="wide")


def _ink_for(hex_color):
    h = hex_color.lstrip("#")
    red, green, blue = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    luminance = (0.299 * red + 0.587 * green + 0.114 * blue) / 255
    return "#17202a" if luminance >= 0.62 else "#f7f9fb"


def apply_theme(background, icon):
    ink = _ink_for(background)
    st.markdown(
        f"""
        <style>
        .stApp,
        [data-testid="stHeader"],
        [data-testid="stAppViewContainer"] {{
            background-color: {background};
        }}
        [data-testid="stAppViewContainer"],
        [data-testid="stAppViewContainer"] .block-container {{
            color: {ink};
        }}
        [data-testid="stAppViewContainer"] h1,
        [data-testid="stAppViewContainer"] h2,
        [data-testid="stAppViewContainer"] h3,
        [data-testid="stAppViewContainer"] p,
        [data-testid="stAppViewContainer"] label,
        [data-testid="stAppViewContainer"] span,
        [data-testid="stCaptionContainer"],
        [data-testid="stMetricValue"],
        [data-testid="stMetricLabel"] {{
            color: {ink};
        }}
        [data-testid="stHeader"] button svg,
        [data-testid="stToolbar"] svg,
        [data-testid="stSidebarCollapseButton"] svg,
        [data-testid="stSidebarCollapsedControl"] svg,
        [data-testid="stChatInputSubmitButton"] svg,
        [data-testid="stIconMaterial"] {{
            color: {icon};
            fill: {icon};
        }}
        [data-testid="stColorPickerBlock"] {{
            border: 1px solid #8a939c;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


if MODEL_NAME != LITERATURE_MODEL:
    st.error(f"Literature index uses {MODEL_NAME}, expected {LITERATURE_MODEL}.")
    st.stop()

background = st.sidebar.color_picker("Background", "#ffffff")
icon = st.sidebar.color_picker("Icon color", "#31333f")
apply_theme(background, icon)


@st.cache_data(show_spinner="Loading 2024 forecasts")
def load_board():
    preds = pd.read_parquet(MODELS / "model1_predictions.parquet")
    preds = preds[preds["split"] == "test"].drop(columns=["split", "event_days", "y7", "y30", "y90"])
    info = pd.read_csv(
        DATA / "project_dataset.csv",
        usecols=["cve_id", "description", "cwe", "cvss_score", "severity", "attack_vector",
                 "attack_complexity", "privileges_required", "user_interaction", "scope",
                 "exploitability_score", "impact_score", "epss_d1", "epss_available_day0",
                 "vendor", "product"],
    )
    board = preds.merge(info, on="cve_id", how="left")
    board["t0"] = pd.to_datetime(board["t0"])
    board = board.sort_values(["t0", "p30", "cve_id"], ascending=[True, False, True])
    board["rank_in_day"] = board.groupby("t0").cumcount() + 1
    board["published_that_day"] = board.groupby("t0")["cve_id"].transform("size")
    return board.set_index("cve_id", drop=False)


@st.cache_data(show_spinner="Loading classification scores")
def load_classifiers():
    path = RESULTS / "model2_xgboost_scores.csv"
    if not path.exists():
        return None
    scores = pd.read_csv(path).drop_duplicates("cve_id")
    return scores.set_index("cve_id")


def shown(val):
    if pd.isna(val):
        return None
    if isinstance(val, str):
        return val
    try:
        num = float(val)
    except (TypeError, ValueError):
        return str(val)
    return int(num) if num.is_integer() else round(num, 6)


def pct(x):
    return f"{x:.1%}" if x >= 0.001 else "under 0.1%"


RISK_WORDS = {"HIGH": "High", "MEDIUM": "Moderate", "LOW": "Low"}


def xgboost_score(cve_id, scores):
    """Risk labels written by model2_classification.ipynb: High >= 70%, Moderate >= 30%, else Low."""
    if not isinstance(scores, pd.DataFrame) or cve_id not in scores.index:
        return None
    value = scores.loc[cve_id, "probability"]
    label = scores.loc[cve_id, "risk"]
    if pd.isna(value) or pd.isna(label):
        return None
    return {
        "model": "XGBoost",
        "source": "model2_classification.ipynb",
        "p_exploited": round(float(value), 6),
        "risk": RISK_WORDS.get(str(label).upper(), str(label).title()),
        "bands": "High at 70% or more, Moderate from 30% up to 70%, otherwise Low.",
    }


def build_packet(r, classifiers):
    epss = shown(r["epss_d1"]) if r["epss_available_day0"] == 1 else None
    description = clean_text(str(r["description"])) if "clean_text" in globals() else str(r["description"])
    return {
        "cve_id": r["cve_id"],
        "vendor": shown(r["vendor"]),
        "product": shown(r["product"]),
        "decision_day": str(pd.Timestamp(r["t0"]).date()),
        "forecast": {
            "p7": float(r["p7"]),
            "p30": float(r["p30"]),
            "p90": float(r["p90"]),
            "rank_in_day": int(r["rank_in_day"]),
            "published_that_day": int(r["published_that_day"]),
        },
        "day0": {
            "epss": epss,
            "cvss": shown(r["cvss_score"]),
            "severity": shown(r["severity"]),
            "attack_vector": shown(r["attack_vector"]),
            "attack_complexity": shown(r["attack_complexity"]),
            "privileges_required": shown(r["privileges_required"]),
            "user_interaction": shown(r["user_interaction"]),
            "scope": shown(r["scope"]),
            "exploitability": shown(r["exploitability_score"]),
            "impact": shown(r["impact_score"]),
            "cwe": shown(r["cwe"]),
        },
        "description": str(r["description"]),
        "xgboost": (score := xgboost_score(r["cve_id"], classifiers)),
        "risk": None if score is None else score["risk"],
        "literature": retrieve_for_cve(
            description=description,
            cwe=shown(r["cwe"]),
            attack_vector=shown(r["attack_vector"]),
            cvss=shown(r["cvss_score"]),
        ),
    }


def public_packet(packet, include_model=False, include_inputs=False, plain=False):
    """The opening summary explains the result. The risk word and percentages stay off that text."""
    forecast = packet["forecast"]
    literature = packet.get("literature") or {}
    payload = {
        "cve_id": packet["cve_id"],
        "vendor": packet["vendor"],
        "product": packet["product"],
        "published": packet["decision_day"],
        "description": packet["description"],
        "background": [p["passage"] for p in literature.get("passages", [])],
    }
    if not plain:
        payload["risk"] = packet.get("risk")
        payload["chance_of_exploitation"] = {
            "within_7_days": pct(forecast["p7"]),
            "within_30_days": pct(forecast["p30"]),
            "within_90_days": pct(forecast["p90"]),
        }
    if include_inputs:
        payload["day0"] = packet["day0"]
    if include_model:
        payload["xgboost"] = packet.get("xgboost")
        payload["forecast"] = forecast
    return payload


def literature_entries():
    rows = []
    catalog = ROOT / "literature" / "catalog.jsonl"
    for line in catalog.read_text().splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def literature_name_answer():
    lines = ["The literature used is:"]
    lines.extend(f"- {row['citation']}" for row in literature_entries())
    return "\n".join(lines)


PARAGRAPH_SUMMARIES = {
    "jacobs2021-epss": (
        "EPSS publishes a probability that a vulnerability will be seen in exploitation activity. "
        "This project uses the score available on the publication day as an input. "
        "A missing first-day score stays missing, because filling it with zero would look like a real probability of zero. "
        "EPSS is not the chance that CISA lists the CVE within 7, 30, or 90 days, and an explanation may not replace that chance with the EPSS number."
    ),
    "cvss-v31": (
        "CVSS v3.1 summarizes a vulnerability with a base score from 0 to 10 and a severity label. "
        "The score combines how easy the attack is and what happens if it succeeds, using fields such as attack vector, privileges, user interaction, and impact. "
        "This project uses the score known on publication day. "
        "That score describes the vulnerability. It is not the probability that the CVE is later added to the KEV catalog."
    ),
    "cisa-kev": (
        "The Known Exploited Vulnerabilities catalog is CISA's list of vulnerabilities that agencies are instructed to remediate. "
        "Each entry has a CVE id and dateAdded, the day CISA added it. "
        "This project measures the wait from publication to that day and builds the 7-, 30-, and 90-day chances from that wait. "
        "A vendor's earlier listings can inform the forecast. Naming that history is not the same as saying this CVE was added to the catalog."
    ),
    "lundberg2017-shap": (
        "SHAP assigns each input a contribution to a prediction that is already computed. "
        "The contributions add up from a baseline to the prediction: a positive contribution raises the 30-day chance and a negative one lowers it. "
        "The explanation may quote a driver's value and its points. "
        "Those points explain the chance. They are not a new probability, and the written explanation does not recompute them."
    ),
    "discrete-time-hazard": (
        "The timing model asks whether CISA adds a CVE to the KEV catalog within 7, 30, or 90 days of publication. "
        "Time is split into windows, and a listing in an earlier window is also counted in the later ones, so the 90-day chance covers a longer period and can be higher. "
        "The model is trained on earlier years and scored on 2024 only after the settings are fixed. "
        "The chances on the page are these fitted numbers."
    ),
    "classification-xgboost": (
        "The classifier scores whether a CVE is exploited, which is separate from the 7-, 30-, and 90-day listing chances. "
        "Logistic regression is the baseline, random forest is the comparison, and XGBoost supplies the probability on the page. "
        "High means that probability is 70 percent or more, Moderate means 30 percent up to 70 percent, and Low means under 30 percent. "
        "The notes do not change that probability."
    ),
}


def literature_summary_answer():
    parts = []
    for row in literature_entries():
        paragraph = PARAGRAPH_SUMMARIES.get(row["doc_id"], "")
        parts.append(f"**{row['citation']}**\n\n{paragraph}")
    return "\n\n".join(parts)


SHORT_SUMMARIES = {
    "jacobs2021-epss": "EPSS is a first-day probability of exploitation activity. This project uses it as an input, not as the chance of a listing.",
    "cvss-v31": "CVSS v3.1 is a severity score from 0 to 10, known on publication day. It describes the vulnerability. It is not the chance of a later listing.",
    "cisa-kev": "The KEV catalog records the day CISA lists a CVE. This project measures that listing from the publication day.",
    "lundberg2017-shap": "SHAP gives each input a contribution to a prediction that is already computed. Those points explain the 30-day chance. They do not replace it.",
    "discrete-time-hazard": "The timing model estimates a listing within 7, 30, and 90 days. A listing in the first week is also counted at 30 and 90 days.",
    "classification-xgboost": "The classifier scores whether a CVE is exploited. That probability is the risk word: High at 70% or more, Moderate from 30% up to 70%, otherwise Low.",
}


def literature_short_answer():
    parts = []
    for row in literature_entries():
        blurb = SHORT_SUMMARIES.get(row["doc_id"], "")
        parts.append(f"**{row['citation']}**\n\n{blurb}")
    return "\n\n".join(parts)


def wants_shorter(question):
    text = question.lower()
    keys = ("shorter", "shorten", "too long", "brief", "condense", "concise", "less detail", "fewer words")
    return any(key in text for key in keys)


def wants_literature_summary(question):
    text = question.lower()
    keys = ("summar", "what do they say", "what does it say", "explain the literature", "explain the paper", "explain the source")
    return any(key in text for key in keys)


def wants_literature_names(question):
    text = question.lower()
    keys = (
        "literature", "reference", "citation", "paper", "bibliography", "which paper",
    )
    return any(key in text for key in keys)


def wants_model(question):
    text = question.lower()
    keys = ("xgboost", "classifier", "classif", "model", "algorithm", "how did you", "how was")
    return any(key in text for key in keys)


def wants_inputs(question):
    text = question.lower()
    keys = ("input", "cvss", "epss", "cwe", "vector", "feature", "score", "technical", "detail", "raw")
    return any(key in text for key in keys)


def wants_graph(question):
    text = question.lower()
    keys = ("graph", "neo4j", "database")
    return any(key in text for key in keys)


def wants_shap(question):
    text = question.lower()
    keys = ("shap", "contribution", "driver")
    return any(key in text for key in keys)


def wants_where(question):
    text = question.lower()
    keys = ("source", "where did", "where does", "come from", "based on", "how do you know", "what did you use")
    return any(key in text for key in keys)


def graph_answer():
    return (
        "The connections come from a Neo4j graph database named cve. "
        "Each CVE is linked to its product, its vendor, the kind of weakness, and the severity and attack details known on the day it was published. "
        "The explanation uses how many other CVEs share that product, that vendor, or that kind of weakness. "
        "It does not use whether this CVE was later added to the catalog."
    )


def shap_answer():
    return (
        "The reasons in the explanation are SHAP contributions to the 30-day chance. "
        "Each one says whether a fact known on publication day raised that chance or lowered it. "
        "Those contributions explain the chance that is already shown. They are not a new chance."
    )


def where_answer():
    return (
        "The chances within 7, 30, and 90 days come from the timing model in the Model 1 notebook. "
        "The risk word comes from the classifier in the Model 2 notebook. "
        "The reasons in the explanation are SHAP contributions that were already computed for the 30-day chance. "
        "The product, vendor, and weakness connections come from a Neo4j graph database named cve. "
        "The background knowledge comes from the literature collected for this project. "
        "Ask about the literature, the graph, or SHAP if you want one of those in more detail."
    )


def summarize_cve(packet):
    """One plain explanation of why this CVE could be listed. Sources stay unnamed here."""
    literature = packet.get("literature") or {}
    graph = packet.get("graph") or {}
    payload = {
        "cve_id": packet["cve_id"],
        "vendor": packet["vendor"],
        "product": packet["product"],
        "published": packet["decision_day"],
        "description": packet["description"],
        "known_on_publication_day": packet.get("day0") or {},
        "what_moved_the_chance": packet.get("drivers") or [],
        "background": [passage.get("passage") for passage in literature.get("passages", []) if passage.get("passage")],
    }
    if graph.get("found"):
        products = graph.get("products") or []
        payload["connections"] = {
            "product": products[0]["product"] if products else packet.get("product"),
            "vendor": products[0]["vendor"] if products else packet.get("vendor"),
            "other_cves_on_the_same_product": graph.get("same_product"),
            "other_cves_from_the_same_vendor": graph.get("same_vendor"),
            "other_cves_with_the_same_weakness": graph.get("same_cwe"),
        }
    instruction = (
        "You explain, for a reader who is not a security specialist, why this CVE could be added to the KEV catalog. "
        "Use only the JSON. Do not compute a new probability. "
        "The risk word and the chances within 7, 30, and 90 days are already printed above your answer. "
        "Do not repeat any percentage. Do not write a percent sign. "
        "Do not write High, Moderate, Low, or Critical. "
        "Do not use a heading. Write five or six plain sentences. "
        "First say what the description says an attacker could do, and who could do it. "
        "Then say why that makes a catalog listing more or less likely, using what_moved_the_chance. "
        "Mention the strongest reasons, in the order given. For each one, use the everyday wording in what. "
        "If value is a count or a score, you may quote it as what was known that day. "
        "Say separately that it raised or lowered the chance. "
        "Do not write that it raised or lowered the chance by that value. "
        "If connections are present, say how this product, vendor, or kind of weakness compares with other CVEs, "
        "using those counts. The counts are not a new probability and do not mean this CVE was listed. "
        "Use background only to explain the idea in everyday words, for example that a problem counted in the first week "
        "is also counted later, or that a severity score is not itself the chance of a listing. "
        "Do not name a paper, author, citation, model, notebook, graph, database, or the word SHAP. "
        "Do not write a weakness code. "
        "Do not call the same fact both common and uncommon. "
        "Do not say where the information came from. "
        "Do not invent an attack that is not in the description. "
        "If a value is null, say it was missing."
    )
    return _llama(instruction, payload)


def _llama(instruction, payload, question=""):
    user = json.dumps(payload)
    if question:
        user += "\n\nQuestion: " + question
    body = json.dumps({
        "model": "llama3.1:8b",
        "stream": False,
        "options": {"temperature": 0, "num_predict": 1800},
        "messages": [
            {"role": "system", "content": instruction},
            {"role": "user", "content": user},
        ],
    }).encode()
    req = urllib.request.Request(OLLAMA, data=body, headers={"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req, timeout=300))["message"]["content"]
    except urllib.error.URLError as err:
        raise RuntimeError("Ollama is not accepting connections at http://localhost:11434.") from err


def ask_llama(packet, question, show_model=False, show_inputs=False):
    if show_model or show_inputs:
        instruction = (
            "The user asked for more detail. Answer in plain sentences. Use only the JSON. "
            "If they ask how the result was produced, you may name the transformer hazard model and the XGBoost classifier. "
            "The chances within 7, 30, and 90 days are the timing forecast. "
            "The risk word comes from model2_classification.ipynb. "
            "High means the XGBoost probability is 70% or more, Moderate means 30% up to 70%, and Low means under 30%. "
            "If day-0 inputs are in the JSON, explain any field they ask about. If first-day EPSS is null, say it was missing. "
            "Do not name papers or citations unless the question asks for sources."
        )
        payload = public_packet(packet, include_model=show_model, include_inputs=show_inputs)
    else:
        instruction = (
            "The numbers and the risk word are already printed above your answer. "
            "Do not repeat any percentage. Do not use the phrases Risk Level or Chance of Exploitation. "
            "Do not start by defining those phrases. "
            "Write three or four plain sentences that explain the result. "
            "From background, explain that a problem counted in the first week is also counted at 30 days and at 90 days, "
            "so the later figure covers a longer period and can be higher. "
            "From the description, say what an attacker could do, and who could do it. "
            "If background says a first-day score can be missing, and the description does not depend on that, do not invent a score. "
            "Do not invent an attack that is already underway. "
            "Do not write a percent sign. Do not write High, Moderate, or Low. "
            "Do not name a model, paper, author, citation, CVSS, EPSS, or CWE."
        )
        payload = public_packet(packet, plain=True)
    return _llama(instruction, payload, question)


def packet_for(result):
    if st.session_state.get("packet") is None:
        description = result.get("description") or ""
        st.session_state["packet"] = {
            "cve_id": result.get("cve_id") or "New CVE",
            "vendor": result.get("vendor"),
            "product": result.get("product"),
            "decision_day": result["published"],
            "description": description,
            "risk": result["risk"],
            "forecast": {"p7": result["p7"], "p30": result["p30"], "p90": result["p90"]},
            "xgboost": {
                "model": "XGBoost",
                "source": "model2_classification.ipynb",
                "p_exploited": result["probability"],
                "risk": result["risk"],
                "bands": "High at 70% or more, Moderate from 30% up to 70%, otherwise Low.",
            },
            "day0": result.get("day0") or {},
            "drivers": result.get("drivers") or [],
            "literature": retrieve_for_cve(
                description=description,
                cwe=(result.get("day0") or {}).get("cwe"),
                attack_vector=(result.get("day0") or {}).get("attack_vector"),
                cvss=(result.get("day0") or {}).get("cvss"),
            ),
        }
    return st.session_state["packet"]


def show_forecast(result):
    title = result.get("cve_id") or "New CVE"
    st.subheader(title)
    who = " · ".join(part for part in (result.get("vendor"), result.get("product")) if part)
    if who:
        st.write(who)
    st.write(f"Published {result['published']}")
    st.metric("Risk", f"{result['risk']} risk")
    a, b, c = st.columns(3)
    a.metric("Within 7 days", pct(result["p7"]))
    b.metric("Within 30 days", pct(result["p30"]))
    c.metric("Within 90 days", pct(result["p90"]))
    st.caption("Estimated chance this CVE is added to the KEV catalog.")


def graph_for(cve_id):
    if st.session_state.get("graph_id") != cve_id or not (st.session_state.get("graph") or {}).get("found"):
        st.session_state["graph"] = neighborhood(cve_id)
        st.session_state["graph_id"] = cve_id
    return st.session_state["graph"]


def remember(result):
    st.session_state["result"] = result
    st.session_state["messages"] = []
    st.session_state["packet"] = None
    st.session_state["summary"] = None
    st.session_state["last_reply_kind"] = None


st.title("CVE forecast")
st.caption("Risk, and the chance a new CVE is added to the KEV catalog within 7, 30, and 90 days.")

cve_id = st.text_input("CVE", value="CVE-2023-22527").strip().upper()
if cve_id and known_cve(cve_id):
    cached = st.session_state.get("result") or {}
    stale_drivers = any(row.get("value") == "a less common kind" for row in cached.get("drivers") or [])
    if st.session_state.get("shown_id") != cve_id or "drivers" not in cached or stale_drivers:
        with st.spinner("Scoring"):
            remember(score_cve_id(cve_id))
            packet_for(st.session_state["result"])
        st.session_state["shown_id"] = cve_id
    result = st.session_state["result"]
else:
    if st.session_state.get("shown_id") != cve_id:
        st.session_state["shown_id"] = cve_id
        st.session_state["result"] = None
        st.session_state["messages"] = []
        st.session_state["packet"] = None
        st.session_state["summary"] = None
    st.info("This CVE is not in the saved dataset. Enter what was known on the day it was published.")
    with st.form("new_cve"):
        published = st.date_input("Published")
        vendor = st.text_input("Vendor")
        product = st.text_input("Product")
        description = st.text_area("Description")
        left, right = st.columns(2)
        with left:
            cwe = st.text_input("CWE", placeholder="CWE-79")
            cvss_score = st.number_input("CVSS score", min_value=0.0, max_value=10.0, value=0.0, step=0.1)
            exploitability = st.number_input("Exploitability", min_value=0.0, max_value=10.0, value=0.0, step=0.1)
            impact = st.number_input("Impact", min_value=0.0, max_value=10.0, value=0.0, step=0.1)
            references = st.number_input("Reference count", min_value=0, value=0, step=1)
        with right:
            severity = st.selectbox("Severity", ["", "CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
            attack_vector = st.selectbox("Attack vector", ["", "NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"])
            attack_complexity = st.selectbox("Attack complexity", ["", "LOW", "HIGH"])
            privileges = st.selectbox("Privileges required", ["", "NONE", "LOW", "HIGH"])
            interaction = st.selectbox("User interaction", ["", "NONE", "REQUIRED"])
            scope = st.selectbox("Scope", ["", "UNCHANGED", "CHANGED"])
            confidentiality = st.selectbox("Confidentiality", ["", "NONE", "LOW", "HIGH"])
            integrity = st.selectbox("Integrity", ["", "NONE", "LOW", "HIGH"])
            availability = st.selectbox("Availability", ["", "NONE", "LOW", "HIGH"])
        epss_known = st.checkbox("First-day EPSS is available")
        epss = st.number_input("First-day EPSS", min_value=0.0, max_value=1.0, value=0.0, step=0.0001, format="%.4f")
        submitted = st.form_submit_button("Score this CVE")
    if submitted:
        blank = lambda value: None if value == "" else value
        record = {
            "cve_id": cve_id or None,
            "published": pd.Timestamp(published),
            "vendor": vendor,
            "product": product,
            "description": description,
            "cwe": blank(cwe),
            "cvss_score": cvss_score,
            "exploitability_score": exploitability,
            "impact_score": impact,
            "reference_count": references,
            "severity": blank(severity),
            "attack_vector": blank(attack_vector),
            "attack_complexity": blank(attack_complexity),
            "privileges_required": blank(privileges),
            "user_interaction": blank(interaction),
            "scope": blank(scope),
            "confidentiality": blank(confidentiality),
            "integrity": blank(integrity),
            "availability": blank(availability),
            "epss_available_day0": int(epss_known),
            "epss_d1": epss if epss_known else None,
            "description_length": len(description or ""),
        }
        with st.spinner("Scoring and retrieving literature"):
            remember(score_record(record))
            packet_for(st.session_state["result"])
        st.rerun()
    result = st.session_state.get("result")

if not result:
    st.stop()

if st.session_state.get("packet") is None:
    with st.spinner("Retrieving literature"):
        packet_for(result)
if st.session_state.get("graph_id") != result.get("cve_id") or not (st.session_state.get("graph") or {}).get("found"):
    with st.spinner("Reading the CVE graph"):
        graph_for(result.get("cve_id"))

show_forecast(result)
packet = st.session_state["packet"]
packet["graph"] = st.session_state.get("graph") or {}
packet["drivers"] = result.get("drivers") or packet.get("drivers") or []

st.subheader("Why this could be listed")
if st.session_state.get("summary_version") != 6:
    st.session_state["summary"] = None
    st.session_state["summary_version"] = 4
if st.session_state.get("summary") is None:
    try:
        with st.spinner("Writing the explanation"):
            st.session_state["summary"] = summarize_cve(packet)
    except RuntimeError as err:
        st.session_state["summary"] = str(err)
st.write(st.session_state["summary"])

st.subheader("Ask about this CVE")
for message in st.session_state["messages"]:
    with st.chat_message(message["role"]):
        st.write(message["content"])

question = st.chat_input("Ask about this forecast")
if question:
    about_literature = (
        wants_literature_summary(question)
        or wants_literature_names(question)
        or st.session_state.get("last_reply_kind") in {"summary", "short"}
    )
    show_short = wants_shorter(question) and about_literature
    show_summary = wants_literature_summary(question) and not show_short
    show_names = wants_literature_names(question) and not show_summary and not show_short
    show_graph = wants_graph(question)
    show_shap = wants_shap(question) and not show_graph
    show_where = wants_where(question) and not show_graph and not show_shap and not show_names and not show_summary
    show_model = wants_model(question)
    show_inputs = wants_inputs(question)
    st.session_state["messages"].append({"role": "user", "content": question})
    if show_short:
        reply = literature_short_answer()
        st.session_state["last_reply_kind"] = "short"
    elif show_summary:
        reply = literature_summary_answer()
        st.session_state["last_reply_kind"] = "summary"
    elif show_graph:
        reply = graph_answer()
        st.session_state["last_reply_kind"] = "graph"
    elif show_shap:
        reply = shap_answer()
        st.session_state["last_reply_kind"] = "shap"
    elif show_where:
        reply = where_answer()
        st.session_state["last_reply_kind"] = "where"
    elif show_names:
        reply = literature_name_answer()
        st.session_state["last_reply_kind"] = "names"
    else:
        with st.spinner("Writing the explanation"):
            reply = ask_llama(
                packet_for(result), question,
                show_model=show_model,
                show_inputs=show_inputs,
            )
        st.session_state["last_reply_kind"] = "other"
    st.session_state["messages"].append({"role": "assistant", "content": reply})
    st.rerun()
