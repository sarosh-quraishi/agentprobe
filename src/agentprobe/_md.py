"""Markdown rendering helpers shared by the report writers."""
from __future__ import annotations

import re


def md_code(text: str, *, in_table: bool = False) -> str:
    """Render untrusted text (an agent-reported command) as one inline code span.

    - Newlines become a literal `\\n`, so a multi-line command stays on one
      line (one table row / one bullet).
    - The fence is one backtick longer than the longest backtick run inside
      the text, so embedded backticks can't close the span early.
    - With `in_table=True`, `|` is escaped as `\\|`. GFM splits table cells
      before parsing inline code, so an unescaped pipe adds a column even
      inside backticks.
    """
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\\n")
    if in_table:
        text = text.replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    # CommonMark strips one leading/trailing space, so pad when the content
    # itself starts or ends with a backtick.
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"
