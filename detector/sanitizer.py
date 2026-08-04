import re
import html

def sanitize_input(user_input):
    # Remove script tags
    clean = re.sub(r"<script.*?>.*?</script>", "", user_input, flags=re.IGNORECASE)
    
    # Escape remaining HTML
    clean = html.escape(clean)
    
    return clean