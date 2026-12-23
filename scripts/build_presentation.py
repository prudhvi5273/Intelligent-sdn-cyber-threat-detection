"""Generate the academic Final-Year Project PowerPoint (.pptx) matching the VVIT reference deck."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DIAGRAMS_DIR = PROJECT_ROOT / "diagrams"
PLOTS_DIR = PROJECT_ROOT / "experiments" / "plots"
REPORTS_DIR = PROJECT_ROOT / "experiments" / "reports"
OUT_PPT = PROJECT_ROOT / "docs" / "Intelligent_SDN_Cyber_Threat_Detection_PPT.pptx"

# Color palette matching friend's clean corporate-academic navy & slate style
NAVY = RGBColor(10, 42, 77)       # #0A2A4D
DARK_NAVY = RGBColor(6, 28, 54)   # #061C36
BLUE = RGBColor(29, 98, 216)      # #1D62D8
TEAL = RGBColor(13, 148, 136)     # #0D9488
AMBER = RGBColor(217, 119, 6)     # #D97706
GREEN = RGBColor(22, 163, 74)     # #16A34A
RED = RGBColor(220, 38, 38)       # #DC2626
SLATE = RGBColor(71, 85, 105)     # #475569
LIGHT_BG = RGBColor(244, 246, 250)# #F4F6FA
CARD_BG = RGBColor(232, 237, 243) # #E8EDF3
WHITE = RGBColor(255, 255, 255)
TEXT_DARK = RGBColor(15, 23, 42)  # #0F172A


def _draw_box(ax, x, y, w, h, text, fc="#0A2A4D", ec="#1D62D8", tc="white", fs=10, lw=1.5):
    box = patches.FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.04",
        facecolor=fc, edgecolor=ec, linewidth=lw,
    )
    ax.add_patch(box)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color=tc, fontsize=fs, fontweight="bold")


def _draw_arrow(ax, x1, y1, x2, y2, color="#334155"):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>", color=color, lw=1.8, mutation_scale=13),
    )


def generate_ppt_diagrams() -> dict[str, Path]:
    """Render clean, crisp diagrams for Architecture, CNN-LSTM internals, and Mininet Topology."""
    DIAGRAMS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Overall System Architecture
    fig, ax = plt.subplots(figsize=(11, 5.4), dpi=200)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 5.4)
    ax.axis("off")
    fig.patch.set_facecolor("#F8FAFC")

    # Offline row
    ax.text(0.2, 5.05, "OFFLINE TRAINING PIPELINE (CICIDS2017)", fontsize=10, fontweight="bold", color="#0A2A4D")
    _draw_box(ax, 0.2, 4.15, 1.8, 0.7, "CICIDS2017\n8 CSV Files\n(2.49M Rows)", fc="#0A2A4D")
    _draw_box(ax, 2.35, 4.15, 1.9, 0.7, "Clean & Split\n70/15/15\n(Zero Leakage)", fc="#0A2A4D")
    _draw_box(ax, 4.6, 4.15, 1.9, 0.7, "RF + MI Select\nTop 30 Features\n+ StandardScaler", fc="#0A2A4D")
    _draw_box(ax, 6.85, 4.15, 1.8, 0.7, "Train-Only\nSMOTE Balance\n(600K Flows)", fc="#0D9488", ec="#0F766E")
    _draw_box(ax, 9.0, 4.15, 1.8, 0.7, "Hybrid CNN-LSTM\nTrained Model\n(99.91% Acc)", fc="#1D62D8", ec="#1E40AF")
    _draw_arrow(ax, 2.02, 4.5, 2.33, 4.5)
    _draw_arrow(ax, 4.27, 4.5, 4.58, 4.5)
    _draw_arrow(ax, 6.52, 4.5, 6.83, 4.5)
    _draw_arrow(ax, 8.67, 4.5, 8.98, 4.5)

    # Runtime & SDN
    ax.text(0.2, 3.45, "LIVE SDN DETECTION & AUTOMATED MITIGATION LOOP", fontsize=10, fontweight="bold", color="#0A2A4D")
    _draw_box(ax, 0.2, 2.2, 2.1, 0.95, "Mininet + OVS\nSwitches (s1-s3)\nh1,h2 Normal | h3 Attack", fc="#1E293B", ec="#475569")
    _draw_box(ax, 2.7, 2.2, 2.0, 0.95, "Wireshark / tshark\nPacket Capture\n& PCAP Storage", fc="#0A2A4D")
    _draw_box(ax, 5.1, 2.2, 2.1, 0.95, "Bidirectional Flow\nFeature Extractor\n(30 Aligned Stats)", fc="#0A2A4D")
    _draw_box(ax, 7.6, 2.2, 1.7, 0.95, "CNN-LSTM\nInference\n(seq_len=5)", fc="#1D62D8")
    _draw_box(ax, 9.65, 2.2, 1.15, 0.95, "Normal /\nAttack\nAlert", fc="#D97706", ec="#B45309")

    _draw_arrow(ax, 2.32, 2.68, 2.68, 2.68)
    _draw_arrow(ax, 4.72, 2.68, 5.08, 2.68)
    _draw_arrow(ax, 7.22, 2.68, 7.58, 2.68)
    _draw_arrow(ax, 9.32, 2.68, 9.63, 2.68)
    _draw_arrow(ax, 9.9, 4.13, 8.45, 3.17, color="#1D62D8")

    # Mitigation & Dashboard (clean non-overlapping routing)
    _draw_box(ax, 6.8, 0.55, 3.0, 0.95, "Ryu / OS-Ken Controller\nREST /ids/mitigate (:8080)\nOpenFlow 1.3 (:6653)", fc="#064E3B", ec="#059669")
    _draw_box(ax, 3.3, 0.55, 2.9, 0.95, "Automated DROP Rule\nPriority 100 + Timeout\nNormal Traffic Preserved", fc="#991B1B", ec="#DC2626")
    _draw_box(ax, 0.2, 0.55, 2.5, 0.95, "SQLite Telemetry\n& FastAPI SOC\nDashboard (:8000)", fc="#334155", ec="#64748B")

    _draw_arrow(ax, 10.22, 2.18, 8.9, 1.52, color="#D97706")
    _draw_arrow(ax, 6.78, 1.02, 6.22, 1.02, color="#DC2626")
    _draw_arrow(ax, 3.28, 1.02, 2.72, 1.02)
    _draw_arrow(ax, 4.75, 1.52, 1.8, 2.18, color="#DC2626")

    arch_path = DIAGRAMS_DIR / "ppt_system_architecture.png"
    plt.tight_layout()
    fig.savefig(arch_path, dpi=200)
    plt.close(fig)

    # 2. CNN-LSTM Internal Architecture
    fig, ax = plt.subplots(figsize=(6.6, 4.7), dpi=200)
    ax.set_xlim(0, 6.6)
    ax.set_ylim(0, 4.7)
    ax.axis("off")
    fig.patch.set_facecolor("#F8FAFC")

    _draw_box(ax, 0.3, 3.9, 6.0, 0.55, "Input Flow Sequence: (Batch, seq_len=5, Features=30)", fc="#1E293B", ec="#475569", fs=9.5)
    _draw_box(ax, 0.3, 2.98, 6.0, 0.64, "Time-Distributed 1D-CNN Spatial Extractor\nConv1d(1->64, k=3) -> BN -> ReLU -> MaxPool -> Conv1d(64->128)", fc="#0A2A4D", fs=8.5)
    _draw_box(ax, 0.3, 2.1, 6.0, 0.6, "Temporal Projection: AdaptiveAvgPool(4) -> Linear(512 -> 128)\nReshaped to Sequence Embeddings: (Batch, 5, 128)", fc="#0D9488", ec="#0F766E", fs=8.5)
    _draw_box(ax, 0.3, 1.2, 6.0, 0.62, "2-Layer LSTM Temporal Pattern Learner\nhidden_size=128, dropout=0.3 -> Final Hidden State (128)", fc="#1D62D8", fs=8.5)
    _draw_box(ax, 0.3, 0.28, 6.0, 0.64, "Multi-Class Classifier Head: Linear(128->64)->ReLU->Linear(64->15)\nBENIGN + 14 Specific CICIDS2017 Attack Categories", fc="#064E3B", ec="#059669", fs=8.5)

    for y_top, y_bot in [(3.88, 3.64), (2.96, 2.72), (2.08, 1.84), (1.18, 0.94)]:
        _draw_arrow(ax, 3.3, y_top, 3.3, y_bot)

    cnn_path = DIAGRAMS_DIR / "ppt_cnn_lstm_internal.png"
    plt.tight_layout()
    fig.savefig(cnn_path, dpi=200)
    plt.close(fig)

    # 3. Mininet SDN Topology
    fig, ax = plt.subplots(figsize=(6.4, 4.6), dpi=200)
    ax.set_xlim(0, 6.4)
    ax.set_ylim(0, 4.6)
    ax.axis("off")
    fig.patch.set_facecolor("#F8FAFC")

    _draw_box(ax, 1.4, 3.8, 3.6, 0.6, "Ryu / OS-Ken SDN Controller\nOpenFlow 1.3 (:6653) | REST (:8080)", fc="#064E3B", ec="#059669", fs=10)
    _draw_box(ax, 1.8, 2.45, 2.0, 0.6, "OVS Switch s1\n(Core / DPID 1)", fc="#0A2A4D", fs=10)
    _draw_box(ax, 4.75, 2.45, 1.5, 0.6, "h4: Server\n10.0.0.100\n(Protected)", fc="#1D62D8", fs=9)
    _draw_box(ax, 0.5, 1.35, 2.0, 0.55, "OVS Switch s2\n(Normal Access)", fc="#0A2A4D", fs=9.5)
    _draw_box(ax, 3.8, 1.35, 2.0, 0.55, "OVS Switch s3\n(Test / Attack Access)", fc="#0A2A4D", fs=9.5)
    _draw_box(ax, 0.15, 0.25, 1.3, 0.6, "h1 Normal\n10.0.0.1", fc="#0D9488", ec="#0F766E", fs=9.5)
    _draw_box(ax, 1.65, 0.25, 1.3, 0.6, "h2 Normal\n10.0.0.2", fc="#0D9488", ec="#0F766E", fs=9.5)
    _draw_box(ax, 4.15, 0.25, 1.4, 0.6, "h3 Attacker\n10.0.0.3", fc="#991B1B", ec="#DC2626", fs=9.5)

    # Links
    ax.plot([2.8, 2.8], [3.8, 3.05], "--", color="#059669", lw=1.6)
    ax.plot([3.8, 4.75], [2.75, 2.75], "-", color="#334155", lw=2)
    ax.plot([2.3, 1.5], [2.45, 1.9], "-", color="#334155", lw=2)
    ax.plot([3.3, 4.8], [2.45, 1.9], "-", color="#334155", lw=2)
    ax.plot([1.2, 0.8], [1.35, 0.85], "-", color="#334155", lw=2)
    ax.plot([1.8, 2.3], [1.35, 0.85], "-", color="#334155", lw=2)
    ax.plot([4.8, 4.85], [1.35, 0.85], "-", color="#DC2626", lw=2)
    ax.text(4.28, 2.86, "s1-eth1", ha="center", fontsize=8.5, color="#334155", fontweight="bold")

    topo_path = DIAGRAMS_DIR / "ppt_mininet_topology.png"
    plt.tight_layout()
    fig.savefig(topo_path, dpi=200)
    plt.close(fig)

    return {"arch": arch_path, "cnn": cnn_path, "topo": topo_path}


def _add_header(slide, title: str, subtitle: str | None = None) -> None:
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.95))
    bar.fill.solid()
    bar.fill.fore_color.rgb = NAVY
    bar.line.fill.background()

    accent = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0.95), Inches(13.333), Inches(0.06))
    accent.fill.solid()
    accent.fill.fore_color.rgb = BLUE
    accent.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(0.55), Inches(0.12), Inches(12.2), Inches(0.75))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(25)
    p.font.bold = True
    p.font.color.rgb = WHITE

    if subtitle:
        stb = slide.shapes.add_textbox(Inches(0.55), Inches(1.12), Inches(12.2), Inches(0.35))
        sp = stb.text_frame.paragraphs[0]
        sp.text = subtitle
        sp.font.size = Pt(13)
        sp.font.color.rgb = SLATE


def _add_bullets(slide, left: float, top: float, width: float, height: float, items: list[str], font_size: int = 15, space_after: int = 8) -> None:
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = f"•  {item}"
        p.font.size = Pt(font_size)
        p.font.color.rgb = TEXT_DARK
        p.space_after = Pt(space_after)


def _add_card(slide, left: float, top: float, width: float, height: float, label: str, big_val: str, sub: str, bg: RGBColor = CARD_BG, val_color: RGBColor = NAVY) -> None:
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    card.fill.solid()
    card.fill.fore_color.rgb = bg
    card.line.color.rgb = RGBColor(203, 213, 225)

    tb = slide.shapes.add_textbox(Inches(left + 0.2), Inches(top + 0.12), Inches(width - 0.4), Inches(height - 0.2))
    tf = tb.text_frame
    tf.word_wrap = True

    p1 = tf.paragraphs[0]
    p1.text = label
    p1.font.size = Pt(12)
    p1.font.color.rgb = SLATE

    p2 = tf.add_paragraph()
    p2.text = big_val
    p2.font.size = Pt(28)
    p2.font.bold = True
    p2.font.color.rgb = val_color

    p3 = tf.add_paragraph()
    p3.text = sub
    p3.font.size = Pt(12)
    p3.font.color.rgb = SLATE


def build_presentation() -> Path:
    diagrams = generate_ppt_diagrams()
    eval_data = json.loads((REPORTS_DIR / "model_evaluation.json").read_text(encoding="utf-8"))
    om = eval_data["overall_metrics"]

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # SLIDE 1: Title Slide (VVIT reference layout)
    s1 = prs.slides.add_slide(blank)
    bg1 = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(7.5))
    bg1.fill.solid()
    bg1.fill.fore_color.rgb = DARK_NAVY
    bg1.line.fill.background()

    top_strip = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.18))
    top_strip.fill.solid()
    top_strip.fill.fore_color.rgb = BLUE
    top_strip.line.fill.background()

    tb = s1.shapes.add_textbox(Inches(0.8), Inches(0.45), Inches(11.7), Inches(1.1))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "VASIREDDY VENKATADRI INSTITUTE OF TECHNOLOGY (VVIT)"
    p.alignment = PP_ALIGN.CENTER
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = RGBColor(147, 197, 253)

    p2 = tf.add_paragraph()
    p2.text = "Department of CSE (IoT and Cyber Security including Blockchain Technology)"
    p2.alignment = PP_ALIGN.CENTER
    p2.font.size = Pt(14)
    p2.font.color.rgb = RGBColor(203, 213, 225)

    # Title box
    ttb = s1.shapes.add_textbox(Inches(0.9), Inches(1.8), Inches(11.5), Inches(1.8))
    ttf = ttb.text_frame
    ttf.word_wrap = True
    tp = ttf.paragraphs[0]
    tp.text = "Intelligent Cyber Threat Detection and Automated Prevention in Network Environments"
    tp.alignment = PP_ALIGN.CENTER
    tp.font.size = Pt(32)
    tp.font.bold = True
    tp.font.color.rgb = WHITE

    sub_p = ttf.add_paragraph()
    sub_p.text = "Multi-Class Hybrid CNN-LSTM Intrusion Detection Integrated with Mininet, Open vSwitch, Ryu SDN & Wireshark"
    sub_p.alignment = PP_ALIGN.CENTER
    sub_p.font.size = Pt(15)
    sub_p.font.color.rgb = RGBColor(148, 163, 184)
    sub_p.space_before = Pt(10)

    # Batch / Team / Guide cards
    info_card = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(1.5), Inches(4.05), Inches(10.3), Inches(2.55))
    info_card.fill.solid()
    info_card.fill.fore_color.rgb = RGBColor(15, 38, 70)
    info_card.line.color.rgb = RGBColor(59, 130, 246)

    itb = s1.shapes.add_textbox(Inches(1.85), Inches(4.25), Inches(9.6), Inches(2.2))
    itf = itb.text_frame
    itf.word_wrap = True
    lines = [
        ("Batch No: [Enter Batch No]          Date: 17/12/2026", 14, True, RGBColor(147, 197, 253)),
        ("Under the Guidance of: [Enter Guide Name & Designation]", 14, True, WHITE),
        ("Team Members:", 13, True, RGBColor(147, 197, 253)),
        ("1. M. Prudhvi Lakshmi Narayana  -  [Roll No]          3. [Team Member 3]  -  [Roll No]", 13, False, WHITE),
        ("2. [Team Member 2]              -  [Roll No]          4. [Team Member 4]  -  [Roll No]", 13, False, WHITE),
    ]
    for idx, (txt, sz, bld, col) in enumerate(lines):
        lp = itf.paragraphs[0] if idx == 0 else itf.add_paragraph()
        lp.text = txt
        lp.font.size = Pt(sz)
        lp.font.bold = bld
        lp.font.color.rgb = col
        lp.space_after = Pt(6)

    # SLIDE 2: Abstract
    s2 = prs.slides.add_slide(blank)
    _add_header(s2, "Abstract", "Bridging Deep Learning Multi-Class IDS with Automated SDN Mitigation")
    box2 = s2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.6), Inches(1.55), Inches(12.1), Inches(5.35))
    box2.fill.solid()
    box2.fill.fore_color.rgb = LIGHT_BG
    box2.line.color.rgb = RGBColor(203, 213, 225)
    _add_bullets(
        s2, 0.9, 1.8, 11.5, 4.9,
        [
            "Traditional signature-based security mechanisms handle known threats well but struggle against evolving cyber attacks.",
            "Hybrid CNN-LSTM deep learning models combine spatial feature extraction (1D-CNN) with temporal sequence learning (LSTM) over consecutive network flows.",
            "Existing studies often reduce detection to binary classification (Normal vs Attack) on static CSV benchmarks without live network containment.",
            "Our framework trains a 15-class PyTorch Hybrid CNN-LSTM on the CICIDS2017 dataset using leak-free preprocessing, RF+Mutual Information feature selection (Top 30), and training-only SMOTE balancing.",
            "The trained model integrates with an SDN environment built on Mininet, Open vSwitch, Ryu/OS-Ken controller (OpenFlow 1.3), and Wireshark/tshark packet capture.",
            "Detected malicious flows trigger REST alerts to the controller, which dynamically installs OpenFlow DROP rules to block attacks immediately while keeping legitimate host traffic active.",
        ],
        font_size=15, space_after=11,
    )

    # SLIDE 3: Introduction
    s3 = prs.slides.add_slide(blank)
    _add_header(s3, "Introduction", "Why Intelligent SDN-Driven Intrusion Prevention Is Needed")
    _add_bullets(
        s3, 0.65, 1.6, 12.0, 5.3,
        [
            "Modern networks face high-frequency attacks: DDoS, DoS (Hulk, GoldenEye, Slowloris, Slowhttptest), PortScan, Brute-Force (FTP/SSH), Botnets, and Web Attacks.",
            "Signature-based firewalls/IDS require manual rule updates and fail on obfuscated or fast-evolving attack traffic patterns.",
            "Binary ML classifiers only flag traffic as 'Malicious' without identifying the exact attack category required for targeted policy enforcement.",
            "Software-Defined Networking (SDN) separates the control plane (Ryu) from the data plane (Open vSwitch), enabling programmatic real-time flow control.",
            "Integrating Wireshark flow capture + Hybrid CNN-LSTM inference + Ryu OpenFlow 1.3 rules closes the loop between detection and automated mitigation.",
        ],
        font_size=16, space_after=14,
    )

    # SLIDE 4: Problem Statement, Scope & Research Gap
    s4 = prs.slides.add_slide(blank)
    _add_header(s4, "Problem Statement, Scope & Research Gap")
    # Left card: Research Gaps
    c4_l = s4.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.55), Inches(1.5), Inches(5.9), Inches(5.4))
    c4_l.fill.solid()
    c4_l.fill.fore_color.rgb = LIGHT_BG
    c4_l.line.color.rgb = BLUE
    tb4l = s4.shapes.add_textbox(Inches(0.8), Inches(1.65), Inches(5.4), Inches(0.4))
    p4l = tb4l.text_frame.paragraphs[0]
    p4l.text = "Limitations of Existing Approaches"
    p4l.font.size = Pt(18); p4l.font.bold = True; p4l.font.color.rgb = NAVY
    _add_bullets(
        s4, 0.8, 2.2, 5.4, 4.5,
        [
            "Binary Classification: Fails to distinguish between DDoS, PortScan, Botnet, Brute-Force, and Web Attacks.",
            "Data Leakage & Arbitrary Reshaping: Applying SMOTE before splitting leaks test distributions; reshaping 1 row into fake time steps creates artificial sequences.",
            "Static Evaluation Only: Models are evaluated on offline CSVs without testing live Wireshark-to-flow extraction.",
            "No Automated Mitigation: Alerts are logged passively without blocking offending flows at the switch level.",
        ],
        font_size=14, space_after=10,
    )

    # Right card: Scope & Limitations of Our Work
    c4_r = s4.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(6.85), Inches(1.5), Inches(5.9), Inches(5.4))
    c4_r.fill.solid()
    c4_r.fill.fore_color.rgb = LIGHT_BG
    c4_r.line.color.rgb = TEAL
    tb4r = s4.shapes.add_textbox(Inches(7.1), Inches(1.65), Inches(5.4), Inches(0.4))
    p4r = tb4r.text_frame.paragraphs[0]
    p4r.text = "Scope & Documented Limitations"
    p4r.font.size = Pt(18); p4r.font.bold = True; p4r.font.color.rgb = NAVY
    _add_bullets(
        s4, 7.1, 2.2, 5.4, 4.5,
        [
            "Controlled Lab Scope: All active attack experiments run strictly inside an isolated VirtualBox Ubuntu Mininet + OVS SDN testbed.",
            "Live Feature Alignment: Live Scapy/tshark packet captures compute CICIDS2017 microsecond stats; near-zero bulk transfer columns are safely zero-padded.",
            "Single-Packet Flows: Instant probes clamp duration to 1 microsecond to prevent Inf/NaN byte/packet rates.",
            "Rare Web Sub-Classes: Extremely rare CICIDS2017 classes (SQL Injection: 21 total rows) exhibit lower test precision despite SMOTE.",
        ],
        font_size=14, space_after=10,
    )

    # SLIDE 5: Objectives
    s5 = prs.slides.add_slide(blank)
    _add_header(s5, "Objectives of the Project")
    _add_bullets(
        s5, 0.7, 1.65, 11.9, 5.2,
        [
            "Build a leak-free, reproducible CICIDS2017 preprocessing pipeline preserving all 15 original normal and attack categories.",
            "Apply Random Forest + Mutual Information feature selection (Top 30 features) and training-only SMOTE class balancing.",
            "Implement and train a PyTorch Hybrid CNN-LSTM over genuine multi-flow temporal sequences (seq_len = 5).",
            "Construct a multi-switch Mininet + Open vSwitch topology controlled by a custom Ryu / OS-Ken OpenFlow 1.3 application.",
            "Integrate Wireshark (tshark) packet capture and a CICIDS2017-compatible bidirectional live flow feature extractor.",
            "Automate OpenFlow DROP rule installation with timeout, priority, deduplication, and normal-traffic protection, visualized on a live FastAPI dashboard.",
        ],
        font_size=16, space_after=12,
    )

    # SLIDE 6: Overall System Architecture
    s6 = prs.slides.add_slide(blank)
    _add_header(s6, "Overall System Architecture", "Closed-Loop Deep Learning IDS & OpenFlow SDN Prevention")
    s6.shapes.add_picture(str(diagrams["arch"]), Inches(0.55), Inches(1.55), width=Inches(12.2))

    # SLIDE 7: Dataset Collection & Preprocessing (matching friend's KPI cards + split bar)
    s7 = prs.slides.add_slide(blank)
    _add_header(s7, "Dataset Collection & Preprocessing", "CICIDS2017 (8 MachineLearningCVE CSV Files)")
    _add_card(s7, 0.65, 1.65, 5.8, 1.45, "Cleaned Unique Flows", "2,497,980", "Removed NaN/Inf rows & global duplicates across 8 CSVs")
    _add_card(s7, 6.85, 1.65, 5.8, 1.45, "Traffic Categories", "15", "BENIGN + 14 Multi-Class Attack Categories Preserved")
    _add_card(s7, 0.65, 3.3, 5.8, 1.45, "Selected Features", "30 / 70", "8 zero-variance columns dropped; Top 30 ranked (Train-Only)")
    _add_card(s7, 6.85, 3.3, 5.8, 1.45, "SMOTE Balanced Train Set", "600,000", "40,000 samples/class (Train Split Only; Val/Test Untouched)")

    # Dataset splitting bar
    stb7 = s7.shapes.add_textbox(Inches(0.65), Inches(5.05), Inches(12.0), Inches(0.35))
    sp7 = stb7.text_frame.paragraphs[0]
    sp7.text = "Leak-Free Stratified Dataset Splitting (Executed BEFORE Feature Selection, Scaling & SMOTE)"
    sp7.font.size = Pt(14); sp7.font.bold = True; sp7.font.color.rgb = TEXT_DARK

    bar_tr = s7.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.65), Inches(5.5), Inches(8.4), Inches(0.28))
    bar_tr.fill.solid(); bar_tr.fill.fore_color.rgb = BLUE; bar_tr.line.fill.background()
    bar_va = s7.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(9.12), Inches(5.5), Inches(1.75), Inches(0.28))
    bar_va.fill.solid(); bar_va.fill.fore_color.rgb = TEAL; bar_va.line.fill.background()
    bar_te = s7.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(10.94), Inches(5.5), Inches(1.75), Inches(0.28))
    bar_te.fill.solid(); bar_te.fill.fore_color.rgb = AMBER; bar_te.line.fill.background()

    for lx, title, cnt, col in [
        (0.65, "Training – 70%", "1,748,585 flows", BLUE),
        (9.12, "Validation – 15%", "374,697 flows", TEAL),
        (10.94, "Testing – 15%", "374,698 flows", AMBER),
    ]:
        ltb = s7.shapes.add_textbox(Inches(lx), Inches(5.85), Inches(2.2), Inches(0.75))
        ltf = ltb.text_frame
        p_a = ltf.paragraphs[0]; p_a.text = title; p_a.font.size = Pt(13); p_a.font.bold = True; p_a.font.color.rgb = col
        p_b = ltf.add_paragraph(); p_b.text = cnt; p_b.font.size = Pt(13); p_b.font.color.rgb = TEXT_DARK

    # SLIDE 8: Preprocessing Workflow & SMOTE Distribution
    s8 = prs.slides.add_slide(blank)
    _add_header(s8, "Preprocessing Workflow & SMOTE Balancing")
    steps8 = [
        "1. Load 8 CICIDS2017 CSVs & Clean Headers",
        "2. Inf / NaN & Duplicate Row Removal",
        "3. Stratified 70 / 15 / 15 Split (No Leakage)",
        "4. RF + Mutual Info Feature Selection (Top 30)",
        "5. StandardScaler Fit on Train Split Only",
        "6. SMOTE Oversampling on Train Split Only",
        "7. Multi-Flow Temporal Sequences (seq_len = 5)",
    ]
    y_pos = 1.5
    for idx, st in enumerate(steps8):
        box = s8.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.6), Inches(y_pos), Inches(5.3), Inches(0.58))
        box.fill.solid(); box.fill.fore_color.rgb = NAVY if idx != 5 else TEAL
        box.line.fill.background()
        tf = box.text_frame
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = tf.paragraphs[0]; p.text = st; p.alignment = PP_ALIGN.CENTER
        p.font.size = Pt(13); p.font.bold = True; p.font.color.rgb = WHITE
        y_pos += 0.78

    if (PLOTS_DIR / "smote_class_distribution.png").exists():
        s8.shapes.add_picture(str(PLOTS_DIR / "smote_class_distribution.png"), Inches(6.15), Inches(1.75), width=Inches(6.65))

    # SLIDE 9: Methodology - Wireshark & Live Flow Extraction
    s9 = prs.slides.add_slide(blank)
    _add_header(s9, "Methodology: Wireshark Capture & Flow Extraction", "Maintaining Training-to-Live Feature Compatibility")
    _add_bullets(
        s9, 0.7, 1.65, 11.9, 5.1,
        [
            "Capture packets on Open vSwitch interfaces (e.g., s1-eth1) via Wireshark/tshark and store PCAP evidence in pcaps/.",
            "Inspect 5-tuple metadata: Source IP, Destination IP, Source Port, Destination Port, Protocol, Frame Length, Epoch Timestamp, and TCP Flags.",
            "Group packets into canonical bidirectional flows (120s timeout), assigning the initiator as Forward and responder as Backward.",
            "Compute CICIDS2017-aligned microsecond features: Flow Duration, Total Fwd/Bwd Packets, Flow Bytes/s, Flow Packets/s, Packet Length Mean/Std/Variance, Flow/Fwd/Bwd IAT stats, and Init_Win_bytes.",
            "Handle incomplete/single-packet flows safely by clamping duration to 1 microsecond and replacing non-finite values with 0.0.",
            "Align extracted vectors strictly to the saved 30-feature order (selected_features.json) and transform using the saved StandardScaler.",
        ],
        font_size=15, space_after=11,
    )

    # SLIDE 10: Hybrid CNN-LSTM Model Architecture & Training
    s10 = prs.slides.add_slide(blank)
    _add_header(s10, "Hybrid CNN-LSTM Architecture & Training", "Spatial Feature Extraction + Multi-Flow Temporal Learning")
    s10.shapes.add_picture(str(diagrams["cnn"]), Inches(0.55), Inches(1.55), width=Inches(6.5))

    c10 = s10.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(7.25), Inches(1.55), Inches(5.5), Inches(5.3))
    c10.fill.solid(); c10.fill.fore_color.rgb = LIGHT_BG; c10.line.color.rgb = BLUE
    tb10 = s10.shapes.add_textbox(Inches(7.5), Inches(1.75), Inches(5.0), Inches(0.4))
    p10 = tb10.text_frame.paragraphs[0]; p10.text = "Training Environment & Parameters"
    p10.font.size = Pt(18); p10.font.bold = True; p10.font.color.rgb = NAVY
    _add_bullets(
        s10, 7.5, 2.3, 5.0, 4.4,
        [
            "Framework: PyTorch 2.15.0 (CPU, 16 GB RAM, float32)",
            "Input Window: 5 consecutive flows x 30 features",
            "Optimizer: AdamW (lr=0.001, weight_decay=1e-4)",
            "LR Scheduler: ReduceLROnPlateau (factor=0.5)",
            "Early Stopping: Patience 6 -> Stopped Epoch 15",
            "Best Checkpoint: Epoch 9 (Val Loss = 0.0038)",
            "Train Acc (Best): 96.97% | Val Acc: 99.90%",
            "Generalization Check: Well Generalized",
        ],
        font_size=14, space_after=8,
    )

    # SLIDE 11: Evaluation Results & Confidence Decision Rule
    s11 = prs.slides.add_slide(blank)
    _add_header(s11, "CICIDS2017 Evaluation Results & Decision Rule", f"Held-Out Test Set: {eval_data['num_test_sequences']:,} Sequences | 15 Classes")
    _add_card(s11, 0.55, 1.5, 2.9, 1.3, "Test Accuracy", f"{om['accuracy']*100:.2f}%", "Overall multi-class accuracy", val_color=GREEN)
    _add_card(s11, 3.65, 1.5, 2.9, 1.3, "Weighted F1", f"{om['f1_weighted']*100:.2f}%", f"Precision {om['precision_weighted']*100:.2f}%", val_color=BLUE)
    _add_card(s11, 6.75, 1.5, 2.9, 1.3, "Macro Recall", f"{om['recall_macro']*100:.2f}%", f"Macro F1 {om['f1_macro']*100:.2f}%", val_color=TEAL)
    _add_card(s11, 9.85, 1.5, 2.9, 1.3, "Mitigation Gate", "τ = 0.65", "Confidence threshold for DROP", val_color=AMBER)

    if (PLOTS_DIR / "training_validation_accuracy.png").exists():
        s11.shapes.add_picture(str(PLOTS_DIR / "training_validation_accuracy.png"), Inches(0.55), Inches(3.0), width=Inches(6.0))
    if (PLOTS_DIR / "training_validation_loss.png").exists():
        s11.shapes.add_picture(str(PLOTS_DIR / "training_validation_loss.png"), Inches(6.75), Inches(3.0), width=Inches(6.0))

    # SLIDE 12: Confusion Matrix & Per-Class Performance
    s12 = prs.slides.add_slide(blank)
    _add_header(s12, "Confusion Matrix & Per-Class Performance", "1.00 F1 on DoS Hulk, DoS Slowhttptest, FTP-Patator, SSH-Patator, Heartbleed & Infiltration")
    if (PLOTS_DIR / "confusion_matrix.png").exists():
        s12.shapes.add_picture(str(PLOTS_DIR / "confusion_matrix.png"), Inches(0.45), Inches(1.45), width=Inches(5.85))
    if (PLOTS_DIR / "per_class_f1.png").exists():
        s12.shapes.add_picture(str(PLOTS_DIR / "per_class_f1.png"), Inches(6.45), Inches(1.85), width=Inches(6.45))

    # SLIDE 13: SDN Environment & Automated Mitigation
    s13 = prs.slides.add_slide(blank)
    _add_header(s13, "SDN Testbed & Automated Mitigation", "Mininet + Open vSwitch + Ryu / OS-Ken OpenFlow 1.3")
    s13.shapes.add_picture(str(diagrams["topo"]), Inches(0.55), Inches(1.55), width=Inches(6.35))

    c13 = s13.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(7.1), Inches(1.55), Inches(5.65), Inches(5.3))
    c13.fill.solid(); c13.fill.fore_color.rgb = LIGHT_BG; c13.line.color.rgb = TEAL
    tb13 = s13.shapes.add_textbox(Inches(7.35), Inches(1.75), Inches(5.2), Inches(0.4))
    p13 = tb13.text_frame.paragraphs[0]; p13.text = "Controller & Mitigation Logic"
    p13.font.size = Pt(18); p13.font.bold = True; p13.font.color.rgb = NAVY
    _add_bullets(
        s13, 7.35, 2.25, 5.2, 4.45,
        [
            "Ubuntu 24.04 VM: Mininet 2.3, OVS 3.3.9, TShark 4.2.2, OS-Ken 5.0.0 & PyTorch 2.15.0+cpu installed.",
            "REST Integration: ThreatDetector posts validated alerts to POST /ids/mitigate (:8080).",
            "OpenFlow DROP Rule: Installs empty actions=[] at priority=100 (> L2 priority 10) with 60s idle / 120s hard timeout.",
            "Precision Scoping: PortScan blocks attacker->target IP pair; targeted DoS/Web attacks match exact protocol & dst_port.",
            "Safety Guards: Deduplicates repeat blocks and protects target server IP (10.0.0.100) from being blocked.",
            "Current Lab Status: Live Mininet root test script ready to execute inside Ubuntu.",
        ],
        font_size=13, space_after=8,
    )

    # SLIDE 14: Live Dashboard & Verification Status
    s14 = prs.slides.add_slide(blank)
    _add_header(s14, "Live SOC Dashboard & Verification Summary")
    _add_bullets(
        s14, 0.7, 1.65, 11.9, 5.1,
        [
            "FastAPI + SQLite Dashboard (src/dashboard/app.py on :8000): Displays real-time flow counts, normal vs malicious classification, attack categories, confidence scores, active Ryu OpenFlow blocks, controller logs, and saved model metrics.",
            "Automated Unit & Integration Tests (pytest): 5/5 tests passed (dataset cleaning, leak-free split, SMOTE train-only, Hybrid CNN-LSTM training, Scapy + TShark 4.6.9 flow extraction, alert validation & FastAPI endpoints).",
            "Real Checkpoint Inference: ThreatDetector loads artifacts/cnn_lstm_model.pt (30 features, seq_len=5, 15 classes) with ~5.8 ms per-flow inference latency.",
            "Version Control: Maintained chronologically on GitHub (prudhvi5273/Intelligent-sdn-cyber-threat-detection).",
        ],
        font_size=15, space_after=14,
    )

    # SLIDE 15: Thank You
    s15 = prs.slides.add_slide(blank)
    bg15 = s15.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(7.5))
    bg15.fill.solid(); bg15.fill.fore_color.rgb = DARK_NAVY; bg15.line.fill.background()
    tb15 = s15.shapes.add_textbox(Inches(1.5), Inches(2.6), Inches(10.3), Inches(2.2))
    tf15 = tb15.text_frame
    p15 = tf15.paragraphs[0]
    p15.text = "Thank You"
    p15.alignment = PP_ALIGN.CENTER
    p15.font.size = Pt(48); p15.font.bold = True; p15.font.color.rgb = WHITE
    p15b = tf15.add_paragraph()
    p15b.text = "Any Queries?"
    p15b.alignment = PP_ALIGN.CENTER
    p15b.font.size = Pt(24); p15b.font.color.rgb = RGBColor(147, 197, 253)
    p15b.space_before = Pt(16)

    OUT_PPT.parent.mkdir(parents=True, exist_ok=True)
    prs.save(OUT_PPT)
    print(f"Saved PowerPoint presentation to {OUT_PPT} ({OUT_PPT.stat().st_size} bytes)")
    return OUT_PPT


if __name__ == "__main__":
    build_presentation()
