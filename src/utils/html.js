/**
 * LEARN: Any text we put inside HTML must be escaped, otherwise a value like
 * <script>...</script> becomes executable code (XSS). On an auth server this is
 * especially dangerous, since a script on the login page can steal credentials.
 */
export function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (char) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
    })[char]);
}
