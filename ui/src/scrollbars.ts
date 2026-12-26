// Scrollbars stay invisible until you scroll or point at the edge of a scrolling area, then
// fade out again. The look is in index.css under "Scrollbars".
const IDLE_MS = 1000;
const EDGE_PX = 20;
const timers = new WeakMap<Element, number>();

function show(el: Element) {
  window.clearTimeout(timers.get(el));
  if (el.getAttribute("data-scrollbar") !== "on") el.setAttribute("data-scrollbar", "on");
  timers.set(el, window.setTimeout(() => el.setAttribute("data-scrollbar", "off"), IDLE_MS));
}

export function autoHideScrollbars() {
  document.addEventListener("scroll", (event) => {
    show(event.target instanceof Element ? event.target : document.documentElement);
  }, { capture: true, passive: true });

  document.addEventListener("pointermove", (event) => {
    if (event.pointerType === "touch") return;
    for (let el = event.target instanceof Element ? event.target : null; el; el = el.parentElement) {
      if (el.scrollHeight <= el.clientHeight) continue;
      const right = el === document.documentElement ? window.innerWidth : el.getBoundingClientRect().right;
      if (right - event.clientX > EDGE_PX || !/auto|scroll/.test(getComputedStyle(el).overflowY)) continue;
      show(el);
      return;
    }
  }, { passive: true });
}
