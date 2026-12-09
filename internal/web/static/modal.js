// Shared confirm/alert dialog backed by the native <dialog> element.
// Forms opt in with data-confirm (body), data-confirm-title, data-confirm-ok,
// and data-confirm-danger. Alerts go through window.airmxAlert({title, body}).
(function () {
  var dialog = document.getElementById("amx-modal");
  if (!dialog) return;

  var titleEl = document.getElementById("amx-modal-title");
  var bodyEl = document.getElementById("amx-modal-body");
  var okBtn = document.getElementById("amx-modal-ok");
  var cancelBtn = document.getElementById("amx-modal-cancel");
  var mark = document.getElementById("amx-modal-mark");
  var iconEl = document.getElementById("amx-modal-icon");
  var pending = null;

  // Fallback light-dismiss for browsers without <dialog closedby="any">
  // (e.g. Safari). Requires both pointerdown and pointerup outside the
  // dialog's bounding box so a text-selection drag onto the backdrop never
  // dismisses it.
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    var outside = function (e) {
      var r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    var pressedOutside = false;
    dialog.addEventListener("pointerdown", function (e) {
      pressedOutside = outside(e);
    });
    dialog.addEventListener("pointerup", function (e) {
      if (pressedOutside && outside(e) && dialog.open) {
        dialog.close("");
      }
      pressedOutside = false;
    });
  }

  dialog.addEventListener("close", function () {
    var confirmed = dialog.returnValue === "ok";
    dialog.returnValue = "";
    if (!pending) return;
    var resolve = pending;
    pending = null;
    resolve(confirmed);
  });

  function open(opts) {
    if (dialog.open) {
      dialog.close("");
    }
    titleEl.textContent = opts.title || "";
    bodyEl.textContent = opts.body || "";
    bodyEl.hidden = !opts.body;
    okBtn.textContent = opts.ok || dialog.dataset.ok || "OK";
    okBtn.className = "btn " + (opts.danger ? "btn-danger" : "btn-primary");
    var showCancel = !!opts.cancel;
    cancelBtn.hidden = !showCancel;
    if (showCancel) cancelBtn.textContent = opts.cancel;
    var tone = opts.danger ? "is-danger" : "is-warn";
    var icon = opts.danger ? "bi-trash" : "bi-exclamation-circle";
    mark.className = "amx-modal-mark " + tone;
    iconEl.className = "bi " + icon;
    dialog.returnValue = "";
    dialog.showModal();
    // Focus the safe action for destructive confirmations.
    (showCancel && opts.danger ? cancelBtn : okBtn).focus();
    return new Promise(function (resolve) {
      pending = resolve;
    });
  }

  window.airmxAlert = function (opts) {
    return open({ title: opts.title, body: opts.body, ok: opts.ok });
  };

  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!form || !form.getAttribute || !form.hasAttribute("data-confirm")) return;
    if (form.dataset.confirmed === "1") return;
    e.preventDefault();
    open({
      title: form.dataset.confirmTitle || "",
      body: form.getAttribute("data-confirm") || "",
      ok: form.dataset.confirmOk || dialog.dataset.ok,
      cancel: dialog.dataset.cancel,
      danger: form.hasAttribute("data-confirm-danger"),
    }).then(function (yes) {
      if (!yes) return;
      form.dataset.confirmed = "1";
      if (typeof form.requestSubmit === "function") form.requestSubmit();
      else form.submit();
    });
  });
})();
