# Renders reStructuredText from stdin to an HTML fragment on stdout (BR-COLLAB-03-006). File reads, URL reads,
# raw HTML and configuration files are off; the caller sanitises the output.
import sys

from docutils.core import publish_parts
from docutils.parsers.rst.directives import images

for directive in (images.Image, images.Figure):
    directive.option_spec.pop("loading", None)  # ":loading: embed" reads a local file

parts = publish_parts(
    source=sys.stdin.buffer.read(),
    writer_name="html5",
    settings_overrides={
        "file_insertion_enabled": False,
        "raw_enabled": False,
        "_disable_config": True,
        "input_encoding": "utf-8",
        "embed_stylesheet": False,
        "syntax_highlight": "none",
        "report_level": 5,
        "halt_level": 4,
        "line_length_limit": 1048576,
    },
)
sys.stdout.buffer.write(parts["html_body"].encode("utf-8"))
