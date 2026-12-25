// Display names: suggest the short PiVPN name while typing, and the rename sheet.
(function () {
  var MAX = 15;
  var form = document.getElementById('form');
  var alias = document.getElementById('alias');
  var name = document.getElementById('name');
  var existing = [];
  try { existing = JSON.parse(form.getAttribute('data-existing') || '[]'); } catch (e) {}
  var nameTouched = false;

  function suggest(display) {
    var t = (display || '').normalize('NFKD').replace(/[^\x00-\x7f]/g, '').replace(/'/g, '').toLowerCase();
    var base = t.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'client';
    if (!/^[a-z]/.test(base)) base = 'd' + base;
    base = base.slice(0, MAX).replace(/-+$/, '');
    if (existing.indexOf(base) === -1) return base;
    for (var i = 2; ; i++) {
      var suffix = '-' + i;
      var c = base.slice(0, MAX - suffix.length).replace(/-+$/, '') + suffix;
      if (existing.indexOf(c) === -1) return c;
    }
  }

  if (alias && name) {
    name.addEventListener('input', function () { nameTouched = name.value.length > 0; });
    alias.addEventListener('input', function () {
      if (!nameTouched) name.value = alias.value.trim() ? suggest(alias.value) : '';
    });
    form.addEventListener('reset', function () { nameTouched = false; });
  }

  var overlay = document.getElementById('alias-overlay');
  var popup = document.getElementById('alias-popup');
  var aliasForm = document.getElementById('alias-form');
  var input = document.getElementById('alias-input');
  var shortLabel = document.getElementById('alias-short');

  function closeRename() { overlay.classList.add('hidden'); popup.classList.add('hidden'); }

  document.querySelectorAll('.js-rename').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var n = btn.getAttribute('data-name');
      aliasForm.setAttribute('action', '/clients/' + encodeURIComponent(n) + '/alias');
      input.value = btn.getAttribute('data-alias') || '';
      input.placeholder = n;
      shortLabel.textContent = 'for ' + n;
      overlay.classList.remove('hidden');
      popup.classList.remove('hidden');
      input.focus();
    });
  });
  document.getElementById('close-alias-form').addEventListener('click', closeRename);
  overlay.addEventListener('click', closeRename);
})();
