// Sends the CSRF token (from <meta name="csrf-token">) with every htmx request
// that changes state. Kept in a file rather than inline so the Content Security
// Policy can forbid inline scripts.
document.addEventListener("htmx:configRequest", function (event) {
  var meta = document.querySelector('meta[name="csrf-token"]');
  if (meta && event.detail.verb !== "get") {
    event.detail.headers["X-CSRF-Token"] = meta.content;
  }
});
