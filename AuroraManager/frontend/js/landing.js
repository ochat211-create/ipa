(async function () {
  await window.AuroraI18n.init();
  window.AuroraI18n.populateSelect(document.getElementById('landing-lang'), () => {
    const mob = document.getElementById('landing-lang-mobile');
    if (mob) mob.value = window.AuroraI18n.getLanguage();
  });
  window.AuroraI18n.populateSelect(document.getElementById('landing-lang-mobile'), () => {
    const desk = document.getElementById('landing-lang');
    if (desk) desk.value = window.AuroraI18n.getLanguage();
  });
})();
