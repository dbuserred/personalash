// The landing page's menu toggle and footer year (a file, not an inline script: the page's CSP allows no inline script).
(function () {
  var t = document.getElementById('menu-toggle');
  t.addEventListener('click', function () {
    var open = document.body.classList.toggle('nav-open');
    t.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  document.querySelectorAll('.mobile-nav a').forEach(function (a) {
    a.addEventListener('click', function () { document.body.classList.remove('nav-open'); t.setAttribute('aria-expanded', 'false'); });
  });
  document.getElementById('year').textContent = String(new Date().getFullYear());
})();
