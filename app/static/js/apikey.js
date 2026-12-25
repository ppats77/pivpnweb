// API key sheet: open, close, copy. After "Create key" the page arrives with the sheet open.
(function () {
  var overlay = document.getElementById('api-overlay');
  var popup = document.getElementById('api-popup');
  function open() { overlay.classList.remove('hidden'); popup.classList.remove('hidden'); }
  function close() {
    overlay.classList.add('hidden'); popup.classList.add('hidden');
    var v = document.getElementById('api-key-value');
    if (v) { v.value = ''; history.replaceState(null, '', '/'); location.replace('/'); }
  }
  document.getElementById('show-api-form').addEventListener('click', open);
  document.getElementById('close-api-form').addEventListener('click', close);
  overlay.addEventListener('click', function () { if (!document.getElementById('api-key-value')) close(); });
  var copy = document.getElementById('copy-api-key');
  if (copy) copy.addEventListener('click', function () {
    var v = document.getElementById('api-key-value');
    v.select();
    (navigator.clipboard ? navigator.clipboard.writeText(v.value) : Promise.reject()).then(
      function () { copy.textContent = 'Copied'; },
      function () { document.execCommand('copy'); copy.textContent = 'Copied'; });
  });
})();
