const menu = document.querySelector('.languages');
document.addEventListener('click', event => {
  if (!menu.contains(event.target)) menu.open = false;
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && menu.open) {
    menu.open = false;
    menu.querySelector('summary').focus();
  }
});
const choices = document.querySelectorAll('.view-choice');
const shot = document.querySelector('#gallery-shot');
for (const choice of choices) {
  choice.addEventListener('click', event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    for (const item of choices) item.removeAttribute('aria-current');
    choice.setAttribute('aria-current','true');
    shot.src = choice.href;
    shot.alt = choice.dataset.alt;
    document.querySelector('#shot-name').textContent = choice.querySelector('strong').textContent;
    for (const link of document.querySelectorAll('.full,.full-link')) link.href = choice.href;
  });
}
