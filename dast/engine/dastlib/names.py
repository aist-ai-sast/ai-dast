"""The rules for a name that becomes a file, a directory or an argument, and for a digest."""

from __future__ import annotations


def is_plain_name(value: object, *, marks: str, longest: int) -> bool:
    """Whether `value` is ASCII letters, digits and `marks`, begins with a letter or a digit, and is no longer than
    `longest`. Such a name holds no path separator, no whitespace and no option prefix."""
    return (isinstance(value, str) and 0 < len(value) <= longest and value.isascii() and value[0].isalnum()
            and all(character.isalnum() or character in marks for character in value))


def is_lower_hex(value: object, length: int) -> bool:
    """Whether `value` is exactly `length` lower-case hexadecimal digits."""
    return (isinstance(value, str) and len(value) == length
            and all(character in "0123456789abcdef" for character in value))
