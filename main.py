"""
main.py - AI URL Safety Checker (Main Application)
====================================================
A professional desktop application built with Python and Tkinter
that analyzes URLs for potential security threats using a combination
of rule-based scoring and a lightweight ML model.

Run this file to launch the application:
    python main.py

Author:  AI URL Safety Checker Project
Version: 1.0.0
"""

import tkinter as tk
from tkinter import ttk, messagebox, font as tkfont
import threading
import time
import os
import sys
import webbrowser

# ── Local module imports ──
from utils import detect_gpu, is_valid_url, COLORS, get_risk_color, get_formatted_datetime
from analyzer import analyze_url
from report import generate_pdf_report


# ══════════════════════════════════════════════════════════════
#  CONSTANTS
# ══════════════════════════════════════════════════════════════

APP_TITLE = "AI URL Safety Checker"
APP_VERSION = "1.0.0"
WINDOW_WIDTH = 1050
WINDOW_HEIGHT = 780
MIN_WIDTH = 900
MIN_HEIGHT = 700


# ══════════════════════════════════════════════════════════════
#  MAIN APPLICATION CLASS
# ══════════════════════════════════════════════════════════════

class URLSafetyCheckerApp:
    """
    Main application class that builds the Tkinter GUI and
    orchestrates the URL analysis workflow.
    """

    def __init__(self, root):
        """
        Initialize the application.

        Args:
            root (tk.Tk): The root Tkinter window.
        """
        self.root = root
        self.analysis_results = None  # stores the latest results

        # ── Window configuration ──
        self.root.title(APP_TITLE)
        self.root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        self.root.minsize(MIN_WIDTH, MIN_HEIGHT)
        self.root.configure(bg=COLORS["bg_dark"])
        self.root.resizable(True, True)

        # Set the window icon (if available)
        icon_path = os.path.join(os.path.dirname(__file__), "assets", "icon.ico")
        if os.path.exists(icon_path):
            self.root.iconbitmap(icon_path)

        # ── Detect GPU ──
        self.gpu_available, self.gpu_message = detect_gpu()

        # ── Build the interface ──
        self._setup_styles()
        self._build_header()
        self._build_input_section()
        self._build_progress_section()
        self._build_results_section()
        self._build_footer()

    # ──────────────────────────────────────────
    #  STYLE SETUP
    # ──────────────────────────────────────────

    def _setup_styles(self):
        """Configure ttk styles for the dark cybersecurity theme."""
        self.style = ttk.Style()
        self.style.theme_use("clam")

        # Progress bar
        self.style.configure(
            "Cyber.Horizontal.TProgressbar",
            troughcolor=COLORS["bg_light"],
            background=COLORS["accent_cyan"],
            darkcolor=COLORS["accent_cyan"],
            lightcolor=COLORS["accent_blue"],
            bordercolor=COLORS["border"],
            thickness=20,
        )

        # Separator
        self.style.configure(
            "Cyber.TSeparator",
            background=COLORS["border"],
        )

    # ──────────────────────────────────────────
    #  HEADER SECTION
    # ──────────────────────────────────────────

    def _build_header(self):
        """Build the top header with title and GPU status."""
        header_frame = tk.Frame(self.root, bg=COLORS["bg_medium"], pady=12)
        header_frame.pack(fill="x")

        # ── Title ──
        title_label = tk.Label(
            header_frame,
            text="🛡️  AI URL Safety Checker",
            font=("Segoe UI", 20, "bold"),
            fg=COLORS["accent_cyan"],
            bg=COLORS["bg_medium"],
        )
        title_label.pack(side="left", padx=20)

        # ── GPU Status Badge ──
        gpu_color = COLORS["safe"] if self.gpu_available else COLORS["text_muted"]
        gpu_label = tk.Label(
            header_frame,
            text=f"  {self.gpu_message}  ",
            font=("Segoe UI", 9),
            fg=gpu_color,
            bg=COLORS["bg_light"],
            relief="flat",
            padx=8,
            pady=3,
        )
        gpu_label.pack(side="right", padx=20)

        # ── Version ──
        ver_label = tk.Label(
            header_frame,
            text=f"v{APP_VERSION}",
            font=("Segoe UI", 9),
            fg=COLORS["text_muted"],
            bg=COLORS["bg_medium"],
        )
        ver_label.pack(side="right", padx=5)

    # ──────────────────────────────────────────
    #  INPUT SECTION
    # ──────────────────────────────────────────

    def _build_input_section(self):
        """Build the URL input area with Analyze and Clear buttons."""
        input_frame = tk.Frame(self.root, bg=COLORS["bg_dark"], pady=10)
        input_frame.pack(fill="x", padx=20)

        # ── Label ──
        url_label = tk.Label(
            input_frame,
            text="Enter URL to Analyze",
            font=("Segoe UI", 11, "bold"),
            fg=COLORS["text_primary"],
            bg=COLORS["bg_dark"],
        )
        url_label.pack(anchor="w")

        # ── Input row ──
        entry_frame = tk.Frame(input_frame, bg=COLORS["bg_dark"])
        entry_frame.pack(fill="x", pady=(5, 0))

        # URL entry field
        self.url_entry = tk.Entry(
            entry_frame,
            font=("Consolas", 12),
            fg=COLORS["text_primary"],
            bg=COLORS["bg_light"],
            insertbackground=COLORS["accent_cyan"],
            relief="flat",
            highlightthickness=2,
            highlightbackground=COLORS["border"],
            highlightcolor=COLORS["accent_cyan"],
        )
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.url_entry.insert(0, "https://")
        self.url_entry.bind("<Return>", lambda e: self._start_analysis())

        # Spacer
        tk.Frame(entry_frame, bg=COLORS["bg_dark"], width=10).pack(side="left")

        # ── Analyze Button ──
        self.analyze_btn = tk.Button(
            entry_frame,
            text="🔍  Analyze URL",
            font=("Segoe UI", 11, "bold"),
            fg="#ffffff",
            bg=COLORS["accent_blue"],
            activebackground=COLORS["accent_cyan"],
            activeforeground="#000000",
            relief="flat",
            cursor="hand2",
            padx=20,
            pady=6,
            command=self._start_analysis,
        )
        self.analyze_btn.pack(side="left")

        # Spacer
        tk.Frame(entry_frame, bg=COLORS["bg_dark"], width=5).pack(side="left")

        # ── Clear Button ──
        self.clear_btn = tk.Button(
            entry_frame,
            text="✕  Clear",
            font=("Segoe UI", 10),
            fg=COLORS["text_secondary"],
            bg=COLORS["bg_light"],
            activebackground=COLORS["bg_medium"],
            activeforeground=COLORS["text_primary"],
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=6,
            command=self._clear_all,
        )
        self.clear_btn.pack(side="left")

    # ──────────────────────────────────────────
    #  PROGRESS SECTION
    # ──────────────────────────────────────────

    def _build_progress_section(self):
        """Build the progress bar and status message area."""
        progress_frame = tk.Frame(self.root, bg=COLORS["bg_dark"], pady=5)
        progress_frame.pack(fill="x", padx=20)

        # ── Status message ──
        self.status_label = tk.Label(
            progress_frame,
            text="Ready to analyze",
            font=("Segoe UI", 10),
            fg=COLORS["text_muted"],
            bg=COLORS["bg_dark"],
            anchor="w",
        )
        self.status_label.pack(fill="x")

        # ── Progress bar ──
        self.progress_var = tk.DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(
            progress_frame,
            variable=self.progress_var,
            maximum=100,
            style="Cyber.Horizontal.TProgressbar",
            length=400,
        )
        self.progress_bar.pack(fill="x", pady=(3, 0))

    # ──────────────────────────────────────────
    #  RESULTS SECTION
    # ──────────────────────────────────────────

    def _build_results_section(self):
        """Build the scrollable results area with all result panels."""
        # ── Scrollable canvas ──
        results_outer = tk.Frame(self.root, bg=COLORS["bg_dark"])
        results_outer.pack(fill="both", expand=True, padx=20, pady=(10, 0))

        self.results_canvas = tk.Canvas(
            results_outer,
            bg=COLORS["bg_dark"],
            highlightthickness=0,
        )
        scrollbar = tk.Scrollbar(
            results_outer,
            orient="vertical",
            command=self.results_canvas.yview,
            bg=COLORS["bg_light"],
            troughcolor=COLORS["bg_dark"],
        )
        self.results_canvas.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        self.results_canvas.pack(side="left", fill="both", expand=True)

        # ── Inner frame for results content ──
        self.results_frame = tk.Frame(self.results_canvas, bg=COLORS["bg_dark"])
        self.results_window = self.results_canvas.create_window(
            (0, 0), window=self.results_frame, anchor="nw"
        )

        # Bind resize events
        self.results_frame.bind("<Configure>", self._on_results_configure)
        self.results_canvas.bind("<Configure>", self._on_canvas_configure)

        # Mouse wheel scrolling
        self.results_canvas.bind_all(
            "<MouseWheel>",
            lambda e: self.results_canvas.yview_scroll(-1 * (e.delta // 120), "units")
        )

        # ── Placeholder message ──
        self.placeholder_label = tk.Label(
            self.results_frame,
            text="Enter a URL above and click 'Analyze URL' to begin\nthe security analysis.",
            font=("Segoe UI", 12),
            fg=COLORS["text_muted"],
            bg=COLORS["bg_dark"],
            justify="center",
            pady=60,
        )
        self.placeholder_label.pack(fill="x")

    def _on_results_configure(self, event):
        """Update scroll region when results frame changes."""
        self.results_canvas.configure(scrollregion=self.results_canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        """Update inner frame width to match canvas."""
        self.results_canvas.itemconfig(self.results_window, width=event.width)

    # ──────────────────────────────────────────
    #  FOOTER
    # ──────────────────────────────────────────

    def _build_footer(self):
        """Build the bottom footer bar."""
        footer_frame = tk.Frame(self.root, bg=COLORS["bg_medium"], pady=6)
        footer_frame.pack(fill="x", side="bottom")

        footer_text = tk.Label(
            footer_frame,
            text="AI URL Safety Checker  •  For Educational Purposes Only  •  Not for Production Use",
            font=("Segoe UI", 8),
            fg=COLORS["text_muted"],
            bg=COLORS["bg_medium"],
        )
        footer_text.pack()

    # ──────────────────────────────────────────
    #  ANALYSIS WORKFLOW
    # ──────────────────────────────────────────

    def _start_analysis(self):
        """
        Validate input and start the analysis in a background thread.
        This keeps the GUI responsive during analysis.
        """
        url = self.url_entry.get().strip()

        # Validation
        if not url or url == "https://":
            messagebox.showwarning("Input Required", "Please enter a URL to analyze.")
            return

        if not is_valid_url(url):
            messagebox.showerror(
                "Invalid URL",
                "The entered URL does not appear to be valid.\n"
                "Please enter a URL like: https://example.com"
            )
            return

        # Disable buttons during analysis
        self.analyze_btn.config(state="disabled")
        self.clear_btn.config(state="disabled")

        # Start analysis in a separate thread
        thread = threading.Thread(target=self._run_analysis, args=(url,), daemon=True)
        thread.start()

    def _run_analysis(self, url):
        """
        Run the full analysis pipeline with animated progress updates.

        This method runs in a background thread and uses root.after()
        to safely update the GUI from the main thread.

        Args:
            url (str): The URL to analyze.
        """
        # Progress stages with display messages
        stages = [
            (0,   "🔄  Validating URL..."),
            (15,  "🔍  Extracting Features..."),
            (35,  "🤖  Running AI Analysis..."),
            (60,  "📊  Calculating Risk Score..."),
            (80,  "📝  Generating Report..."),
            (95,  "✅  Finalizing..."),
        ]

        # Animate through stages
        for progress, message in stages:
            self.root.after(0, self._update_progress, progress, message)
            time.sleep(0.5)  # simulate processing time

        # Perform actual analysis
        try:
            results = analyze_url(url)
            self.analysis_results = results

            # Complete progress
            self.root.after(0, self._update_progress, 100, "✅  Analysis Complete!")
            time.sleep(0.3)

            # Display results on the main thread
            self.root.after(0, self._display_results, results)

        except Exception as e:
            self.root.after(
                0,
                lambda: messagebox.showerror("Analysis Error", f"An error occurred:\n{str(e)}")
            )
            self.root.after(0, self._update_progress, 0, "❌  Analysis failed")

        # Re-enable buttons
        self.root.after(0, lambda: self.analyze_btn.config(state="normal"))
        self.root.after(0, lambda: self.clear_btn.config(state="normal"))

    def _update_progress(self, value, message):
        """
        Update the progress bar and status message.

        Args:
            value (float): Progress percentage (0-100).
            message (str): Status message to display.
        """
        self.progress_var.set(value)
        self.status_label.config(text=message)

    # ──────────────────────────────────────────
    #  RESULTS DISPLAY
    # ──────────────────────────────────────────

    def _display_results(self, results):
        """
        Render all analysis results in the results panel.

        Args:
            results (dict): Complete analysis results from the analyzer.
        """
        # Clear previous results
        for widget in self.results_frame.winfo_children():
            widget.destroy()

        color = get_risk_color(results["classification"])

        # ── 1. Classification Header ──
        self._build_classification_card(results, color)

        # ── 2. Score Cards Row ──
        self._build_score_cards(results, color)

        # ── 3. Risk Score Meter ──
        self._build_risk_meter(results, color)

        # ── 4. Analysis Report Panel ──
        self._build_report_panel(results, color)

        # ── 5. Recommendation ──
        self._build_recommendation_panel(results, color)

        # ── 6. PDF Export Button ──
        self._build_export_button()

        # Reset scroll position to top
        self.results_canvas.yview_moveto(0)

    def _build_classification_card(self, results, color):
        """Build the main classification result card."""
        card = tk.Frame(self.results_frame, bg=COLORS["bg_card"], padx=20, pady=15)
        card.pack(fill="x", pady=(0, 10))

        # Left border accent
        accent = tk.Frame(card, bg=color, width=4)
        accent.pack(side="left", fill="y", padx=(0, 15))

        # Content
        content = tk.Frame(card, bg=COLORS["bg_card"])
        content.pack(side="left", fill="x", expand=True)

        # URL
        tk.Label(
            content,
            text="Analyzed URL",
            font=("Segoe UI", 9),
            fg=COLORS["text_muted"],
            bg=COLORS["bg_card"],
        ).pack(anchor="w")

        tk.Label(
            content,
            text=results["url"],
            font=("Consolas", 11),
            fg=COLORS["accent_cyan"],
            bg=COLORS["bg_card"],
            wraplength=700,
            justify="left",
        ).pack(anchor="w", pady=(2, 8))

        # Classification
        tk.Label(
            content,
            text="Prediction",
            font=("Segoe UI", 9),
            fg=COLORS["text_muted"],
            bg=COLORS["bg_card"],
        ).pack(anchor="w")

        classification_frame = tk.Frame(content, bg=COLORS["bg_card"])
        classification_frame.pack(anchor="w", pady=(2, 0))

        tk.Label(
            classification_frame,
            text=f"  {results['classification']}  ",
            font=("Segoe UI", 16, "bold"),
            fg="#ffffff",
            bg=color,
            padx=10,
            pady=3,
        ).pack(side="left")

        tk.Label(
            classification_frame,
            text=f"  Confidence: {results['confidence']}%",
            font=("Segoe UI", 12),
            fg=color,
            bg=COLORS["bg_card"],
        ).pack(side="left", padx=(10, 0))

    def _build_score_cards(self, results, color):
        """Build the row of score metric cards."""
        row = tk.Frame(self.results_frame, bg=COLORS["bg_dark"])
        row.pack(fill="x", pady=(0, 10))

        cards_data = [
            ("Risk Score",    f"{results['risk_score']}/100", color),
            ("Confidence",    f"{results['confidence']}%",    COLORS["accent_cyan"]),
            ("ML Prediction", results["ml_prediction"],       get_risk_color(results["ml_prediction"])),
            ("ML Confidence", f"{results['ml_confidence']}%", COLORS["accent_purple"]),
        ]

        for title, value, accent_color in cards_data:
            card = tk.Frame(row, bg=COLORS["bg_card"], padx=15, pady=12)
            card.pack(side="left", fill="x", expand=True, padx=(0, 8))

            # Top accent line
            tk.Frame(card, bg=accent_color, height=3).pack(fill="x", pady=(0, 8))

            tk.Label(
                card, text=title,
                font=("Segoe UI", 9),
                fg=COLORS["text_muted"],
                bg=COLORS["bg_card"],
            ).pack(anchor="w")

            tk.Label(
                card, text=value,
                font=("Segoe UI", 18, "bold"),
                fg=accent_color,
                bg=COLORS["bg_card"],
            ).pack(anchor="w")

    def _build_risk_meter(self, results, color):
        """
        Build a visual risk score meter using a Canvas widget.
        Draws a horizontal bar chart from 0 to 100.
        """
        meter_card = tk.Frame(self.results_frame, bg=COLORS["bg_card"], padx=20, pady=15)
        meter_card.pack(fill="x", pady=(0, 10))

        tk.Label(
            meter_card,
            text="Risk Score Meter",
            font=("Segoe UI", 12, "bold"),
            fg=COLORS["text_primary"],
            bg=COLORS["bg_card"],
        ).pack(anchor="w", pady=(0, 10))

        # Canvas for the meter
        meter_canvas = tk.Canvas(
            meter_card,
            height=50,
            bg=COLORS["bg_card"],
            highlightthickness=0,
        )
        meter_canvas.pack(fill="x")

        # Wait for canvas to be drawn to get its width
        meter_card.update_idletasks()
        canvas_width = meter_canvas.winfo_width()
        if canvas_width < 100:
            canvas_width = 700  # fallback width

        bar_height = 30
        bar_y = 10
        padding = 10

        usable_width = canvas_width - (2 * padding)

        # Background bar
        meter_canvas.create_rectangle(
            padding, bar_y,
            padding + usable_width, bar_y + bar_height,
            fill=COLORS["bg_light"],
            outline=COLORS["border"],
            width=1,
        )

        # Gradient zones (green → yellow → red)
        zone_width = usable_width / 3

        # Green zone (0-33)
        meter_canvas.create_rectangle(
            padding, bar_y,
            padding + zone_width, bar_y + bar_height,
            fill="#0d3320", outline="",
        )
        # Yellow zone (34-66)
        meter_canvas.create_rectangle(
            padding + zone_width, bar_y,
            padding + 2 * zone_width, bar_y + bar_height,
            fill="#332b0d", outline="",
        )
        # Red zone (67-100)
        meter_canvas.create_rectangle(
            padding + 2 * zone_width, bar_y,
            padding + usable_width, bar_y + bar_height,
            fill="#330d0d", outline="",
        )

        # Score indicator (filled portion)
        score_width = (results["risk_score"] / 100.0) * usable_width
        meter_canvas.create_rectangle(
            padding, bar_y,
            padding + score_width, bar_y + bar_height,
            fill=color,
            outline="",
        )

        # Score marker (vertical line)
        marker_x = padding + score_width
        meter_canvas.create_line(
            marker_x, bar_y - 5,
            marker_x, bar_y + bar_height + 5,
            fill="#ffffff", width=2,
        )

        # Score text
        meter_canvas.create_text(
            marker_x, bar_y + bar_height + 15,
            text=f"{results['risk_score']}",
            fill=color,
            font=("Segoe UI", 10, "bold"),
        )

        # Zone labels
        meter_canvas.create_text(
            padding + zone_width / 2, bar_y + bar_height / 2,
            text="SAFE", fill=COLORS["safe"],
            font=("Segoe UI", 8, "bold"),
        )
        meter_canvas.create_text(
            padding + 1.5 * zone_width, bar_y + bar_height / 2,
            text="SUSPICIOUS", fill=COLORS["suspicious"],
            font=("Segoe UI", 8, "bold"),
        )
        meter_canvas.create_text(
            padding + 2.5 * zone_width, bar_y + bar_height / 2,
            text="MALICIOUS", fill=COLORS["malicious"],
            font=("Segoe UI", 8, "bold"),
        )

    def _build_report_panel(self, results, color):
        """Build the detailed analysis report panel."""
        report_card = tk.Frame(self.results_frame, bg=COLORS["bg_card"], padx=20, pady=15)
        report_card.pack(fill="x", pady=(0, 10))

        tk.Label(
            report_card,
            text="📋  Analysis Report",
            font=("Segoe UI", 12, "bold"),
            fg=COLORS["text_primary"],
            bg=COLORS["bg_card"],
        ).pack(anchor="w", pady=(0, 10))

        # ── Feature Details ──
        features = results["features"]
        feature_items = [
            ("HTTPS Enabled",       "Yes" if features["is_https"] else "No",
             COLORS["safe"] if features["is_https"] else COLORS["malicious"]),
            ("IP Address as Domain", "Yes" if features["has_ip_address"] else "No",
             COLORS["malicious"] if features["has_ip_address"] else COLORS["safe"]),
            ("URL Length",          f"{features['url_length']} characters",
             COLORS["suspicious"] if features["url_length"] > 75 else COLORS["text_secondary"]),
            ("Number of Dots",     str(features["num_dots"]),       COLORS["text_secondary"]),
            ("Special Characters", str(features["num_special_chars"]),
             COLORS["suspicious"] if features["num_special_chars"] > 5 else COLORS["text_secondary"]),
            ("Subdomains",         str(features["num_subdomains"]),
             COLORS["suspicious"] if features["num_subdomains"] >= 3 else COLORS["text_secondary"]),
            ("'@' Symbol",         "Present" if features["has_at_symbol"] else "Absent",
             COLORS["malicious"] if features["has_at_symbol"] else COLORS["safe"]),
            ("Non-standard Port",  "Yes" if features["has_port"] else "No",
             COLORS["suspicious"] if features["has_port"] else COLORS["text_secondary"]),
        ]

        for name, value, val_color in feature_items:
            row = tk.Frame(report_card, bg=COLORS["bg_card"])
            row.pack(fill="x", pady=2)

            tk.Label(
                row, text=f"  {name}:",
                font=("Segoe UI", 10),
                fg=COLORS["text_secondary"],
                bg=COLORS["bg_card"],
                width=25, anchor="w",
            ).pack(side="left")

            tk.Label(
                row, text=value,
                font=("Segoe UI", 10, "bold"),
                fg=val_color,
                bg=COLORS["bg_card"],
                anchor="w",
            ).pack(side="left")

        # ── Suspicious Keywords ──
        if features["suspicious_words"]:
            kw_frame = tk.Frame(report_card, bg=COLORS["bg_card"])
            kw_frame.pack(fill="x", pady=(5, 2))

            tk.Label(
                kw_frame, text="  Suspicious Keywords:",
                font=("Segoe UI", 10),
                fg=COLORS["text_secondary"],
                bg=COLORS["bg_card"],
                width=25, anchor="w",
            ).pack(side="left")

            kw_text = ", ".join(features["suspicious_words"])
            tk.Label(
                kw_frame, text=kw_text,
                font=("Segoe UI", 10, "bold"),
                fg=COLORS["suspicious"],
                bg=COLORS["bg_card"],
                anchor="w",
                wraplength=500,
                justify="left",
            ).pack(side="left")

        # ── Separator ──
        tk.Frame(report_card, bg=COLORS["border"], height=1).pack(fill="x", pady=10)

        # ── Risk Reasons ──
        tk.Label(
            report_card,
            text="Risk Analysis Details",
            font=("Segoe UI", 11, "bold"),
            fg=COLORS["text_primary"],
            bg=COLORS["bg_card"],
        ).pack(anchor="w", pady=(0, 5))

        for reason in results["reasons"]:
            tk.Label(
                report_card,
                text=f"    {reason}",
                font=("Segoe UI", 10),
                fg=COLORS["text_secondary"],
                bg=COLORS["bg_card"],
                anchor="w",
                wraplength=700,
                justify="left",
            ).pack(anchor="w", pady=1)

    def _build_recommendation_panel(self, results, color):
        """Build the security recommendation panel."""
        rec_card = tk.Frame(self.results_frame, bg=COLORS["bg_card"], padx=20, pady=15)
        rec_card.pack(fill="x", pady=(0, 10))

        # Header
        header_frame = tk.Frame(rec_card, bg=COLORS["bg_card"])
        header_frame.pack(fill="x", pady=(0, 8))

        tk.Label(
            header_frame,
            text="🔒  Security Recommendation",
            font=("Segoe UI", 12, "bold"),
            fg=COLORS["text_primary"],
            bg=COLORS["bg_card"],
        ).pack(side="left")

        # Recommendation content with accent border
        rec_content = tk.Frame(rec_card, bg=COLORS["bg_light"], padx=15, pady=12)
        rec_content.pack(fill="x")

        # Accent bar on the left
        accent = tk.Frame(rec_content, bg=color, width=4)
        accent.pack(side="left", fill="y", padx=(0, 12))

        tk.Label(
            rec_content,
            text=results["recommendation"],
            font=("Segoe UI", 10),
            fg=COLORS["text_primary"],
            bg=COLORS["bg_light"],
            wraplength=700,
            justify="left",
        ).pack(anchor="w", fill="x")

    def _build_export_button(self):
        """Build the PDF export button."""
        export_frame = tk.Frame(self.results_frame, bg=COLORS["bg_dark"], pady=10)
        export_frame.pack(fill="x")

        export_btn = tk.Button(
            export_frame,
            text="📄  Export PDF Report",
            font=("Segoe UI", 11, "bold"),
            fg="#ffffff",
            bg=COLORS["accent_purple"],
            activebackground="#7c3aed",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=20,
            pady=8,
            command=self._export_pdf,
        )
        export_btn.pack()

    # ──────────────────────────────────────────
    #  PDF EXPORT
    # ──────────────────────────────────────────

    def _export_pdf(self):
        """Generate and open a PDF report for the current analysis."""
        if not self.analysis_results:
            messagebox.showinfo("No Results", "Please analyze a URL first.")
            return

        try:
            filepath = generate_pdf_report(self.analysis_results)
            messagebox.showinfo(
                "Report Saved",
                f"PDF report has been saved to:\n{filepath}"
            )
            # Try to open the PDF
            if sys.platform == "win32":
                os.startfile(filepath)
            elif sys.platform == "darwin":
                os.system(f'open "{filepath}"')
            else:
                os.system(f'xdg-open "{filepath}"')

        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to generate PDF:\n{str(e)}")

    # ──────────────────────────────────────────
    #  CLEAR ALL
    # ──────────────────────────────────────────

    def _clear_all(self):
        """Reset the application to its initial state."""
        # Clear URL entry
        self.url_entry.delete(0, tk.END)
        self.url_entry.insert(0, "https://")

        # Reset progress
        self.progress_var.set(0)
        self.status_label.config(text="Ready to analyze")

        # Clear results
        for widget in self.results_frame.winfo_children():
            widget.destroy()

        # Restore placeholder
        self.placeholder_label = tk.Label(
            self.results_frame,
            text="Enter a URL above and click 'Analyze URL' to begin\nthe security analysis.",
            font=("Segoe UI", 12),
            fg=COLORS["text_muted"],
            bg=COLORS["bg_dark"],
            justify="center",
            pady=60,
        )
        self.placeholder_label.pack(fill="x")

        # Clear stored results
        self.analysis_results = None


# ══════════════════════════════════════════════════════════════
#  APPLICATION ENTRY POINT
# ══════════════════════════════════════════════════════════════

def main():
    """Launch the AI URL Safety Checker application."""
    root = tk.Tk()
    app = URLSafetyCheckerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
