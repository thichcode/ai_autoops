from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape
from app.models import ScanJob

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
_jinja_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def render_report_html(job: ScanJob) -> str:
    """Render the client-facing HTML audit report for a ScanJob."""
    template = _jinja_env.get_template("report.html")
    return template.render(job=job)


def render_report_pdf(html: str, output_path: Path) -> Path:
    """Convert rendered HTML into a PDF file via WeasyPrint."""
    from weasyprint import HTML

    output_path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html).write_pdf(str(output_path))
    return output_path
