import re
import urllib.parse

XSS_PATTERNS = [
    r"<script.*?>.*?</script>",
    r"javascript:",
    r"onerror\s*=",
    r"onload\s*=",
    r"alert\s*\(",
    r"<img.*?>",
]

def detect_xss(user_input):
    # Decode URL encoded payload
    decoded_input = urllib.parse.unquote(user_input)

    for pattern in XSS_PATTERNS:
        if re.search(pattern, decoded_input, re.IGNORECASE):
            return True

    return False