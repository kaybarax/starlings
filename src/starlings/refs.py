"""Shared validation for physical managed branch refs.

Git refs are validated here without spawning Git or interpreting a raw branch
name as an already-qualified ref. The service transport limit is measured in
Python Unicode code points across the complete physical ref.
"""

import re


HEADS_PREFIX = "refs/heads/"
MAX_PHYSICAL_REF_CODEPOINTS = 512


def _valid_git_branch_path(value, *, disallow_leading_dash):
    return (
        type(value) is str
        and bool(value.strip())
        and not any(ord(char) < 32 or ord(char) == 127 for char in value)
        and not (disallow_leading_dash and value.startswith("-"))
        and not value.startswith(("/", "."))
        and not value.endswith(("/", "."))
        and not any(token in value for token in ("..", "@{", "//"))
        and not re.search(r"[\s~^:?*\[\\]", value)
        and all(not part.endswith(".lock") and not part.startswith(".") for part in value.split("/"))
        and value != "@"
    )


def valid_branch_name(value):
    """Return whether *value* is a policy-compatible raw branch name."""
    return _valid_git_branch_path(value, disallow_leading_dash=True)


def valid_heads_ref(value, *, max_codepoints=MAX_PHYSICAL_REF_CODEPOINTS):
    """Return whether *value* is a bounded, fully qualified Git heads ref.

    ``max_codepoints`` applies to the complete ref (including ``refs/heads/``),
    not the suffix and not its UTF-8 byte length.
    """
    return (
        type(value) is str
        and len(value) <= max_codepoints
        and value.startswith(HEADS_PREFIX)
        and _valid_git_branch_path(value[len(HEADS_PREFIX):], disallow_leading_dash=False)
    )


def require_heads_ref(value, *, field="ref", max_codepoints=MAX_PHYSICAL_REF_CODEPOINTS):
    """Raise a clear boundary error for an invalid or oversized heads ref."""
    if not valid_heads_ref(value, max_codepoints=max_codepoints):
        if (type(value) is str and value.startswith(HEADS_PREFIX)
                and len(value) > max_codepoints):
            raise ValueError(
                f"{field}: physical branch ref exceeds {max_codepoints} Unicode code points"
            )
        raise ValueError(f"{field}: expected a valid fully qualified Git branch ref")
    return value
