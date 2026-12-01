// Sends the CSRF token (from <meta name="csrf-token">) with every htmx request
// that changes state. Kept in a file rather than inline so the Content Security
// Policy can forbid inline scripts.
document.addEventListener("htmx:configRequest", function (event) {
  var meta = document.querySelector('meta[name="csrf-token"]');
  if (meta && event.detail.verb !== "get") {
    event.detail.headers["X-CSRF-Token"] = meta.content;
  }
});

// "Detect chat ID" lists chats as buttons carrying data-fill (a CSS selector) and
// data-value; clicking one copies the value into that input.
document.addEventListener("click", function (event) {
  var button = event.target.closest("button[data-fill]");
  if (!button) return;
  var input = document.querySelector(button.dataset.fill);
  if (input) {
    input.value = button.dataset.value;
    input.focus();
  }
});
