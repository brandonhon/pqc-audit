// Shows the back-to-top button once the page has scrolled past the hero's
// top half. The page works without this script; the button stays hidden.
const toTop = document.querySelector(".to-top");
const update = () => toTop.classList.toggle("show", window.scrollY > 600);
window.addEventListener("scroll", update, { passive: true });
update();
