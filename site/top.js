// Shows the back-to-top button after 600px of scrolling. Without this
// script the button stays hidden.
const toTop = document.querySelector(".to-top");
const update = () => toTop.classList.toggle("show", window.scrollY > 600);
window.addEventListener("scroll", update, { passive: true });
update();
