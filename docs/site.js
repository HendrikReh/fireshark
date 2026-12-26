// Without scripting, every example is readable in order.
const examples = document.querySelector(".examples");
const panels = Array.from(examples.querySelectorAll("article"));
const switcher = document.createElement("div");
switcher.className = "switcher";
switcher.setAttribute("role", "group");
switcher.setAttribute("aria-label", "Choose a command");

function selectExample(selected) {
  panels.forEach((panel, index) => {
    panel.hidden = index !== selected;
    switcher.children[index].setAttribute("aria-pressed", index === selected);
  });
}

panels.forEach((panel, index) => {
  const title = panel.querySelector("h3");
  const button = document.createElement("button");
  button.textContent = title.textContent;
  button.addEventListener("click", () => selectExample(index));
  switcher.append(button);
  title.hidden = true;
});
examples.prepend(switcher);
selectExample(0);

if (navigator.clipboard) {
  for (const code of document.querySelectorAll(".console code")) {
    const button = document.createElement("button");
    button.className = "copy";
    button.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#copy"/></svg><span aria-live="polite">Copy</span>';
    const label = button.querySelector("span");
    let timer;
    button.addEventListener("click", async () => {
      clearTimeout(timer);
      try {
        await navigator.clipboard.writeText(code.textContent);
        label.textContent = "Copied";
      } catch {
        window.getSelection().selectAllChildren(code);
        label.textContent = "Selected";
      }
      timer = setTimeout(() => { label.textContent = "Copy"; }, 2200);
    });
    code.after(button);
  }
}
