// Packet explorer. The data in packets.js was decoded ahead of time.
{
  const find = (selector) => document.querySelector(selector);
  const color = {
    Ethernet: "--link-layer", IPv4: "--network", TCP: "--transport", UDP: "--transport",
    DNS: "--application", TLS: "--application", QUIC: "--application",
  };
  const make = (tag, text, props = {}) => Object.assign(document.createElement(tag), { textContent: text }, props);
  const paint = (element, name) => { element.style.setProperty("--c", `var(${color[name]})`); return element; };
  const list = find("#packets"), search = find("#search"), narrow = matchMedia("(max-width: 600px)");
  let packet = packets[4], layer = 3;

  function showList() {
    const words = search.value.toLowerCase().split(/\s+/);
    const shown = packets.filter((p) => {
      const text = [p.proto, p.src, p.dst, p.proc, p.app].join(" ").toLowerCase();
      return words.every((word) => text.includes(word));
    });
    find("#count").textContent = shown.length === packets.length ? `${shown.length} packets` : `${shown.length} of ${packets.length} packets`;
    list.replaceChildren(...shown.map((p) => {
      const row = make("button", "", { type: "button" });
      row.setAttribute("aria-pressed", p === packet);
      row.append(make("span", p.n), paint(make("b", p.proto), p.proto),
        make("span", p.proc || "No process"), make("span", `${p.src} → ${p.dst}`, { className: "to" }),
        make("span", `${p.len} bytes`, { className: "size" }));
      row.addEventListener("click", () => {
        packet = p;
        layer = p.layers.length - 1;
        for (const other of list.children) other.setAttribute("aria-pressed", other === row);
        showPacket();
      });
      return row;
    }));
    if (!shown.length) list.append(make("p", "No packet matches. Try Resolver, TLS or 443."));
  }

  function showPacket() {
    const title = make("h3", `Packet ${packet.n}`);
    const facts = [`${packet.time} UTC`, packet.dir];
    if (packet.proc) facts.push(packet.app ? `${packet.proc} for ${packet.app}` : packet.proc);
    title.append(make("span", facts.filter(Boolean).join(" · ")));
    find("#title").replaceChildren(title);
    find("#layers").replaceChildren(...packet.layers.map((l, i) => {
      const button = paint(make("button", l.name, { type: "button" }), l.name);
      button.style.setProperty("--n", l.len);
      button.append(make("small", `${l.len} bytes`));
      button.addEventListener("click", () => showLayer(i));
      return button;
    }));
    showLayer(layer);
  }

  function showLayer(index) {
    layer = index;
    const selected = packet.layers[index], fields = find("#fields");
    [...find("#layers").children].forEach((button, i) => button.setAttribute("aria-pressed", i === index));
    paint(fields, selected.name);
    fields.replaceChildren(...selected.fields.flatMap(([name, ...values]) => {
      const value = make("dd", "");
      values.forEach((text, i) => value.append(...(i ? [make("br", "")] : []), text));
      return [make("dt", name), value];
    }));
    fields.scrollTop = 0;
    showBytes();
  }

  function showBytes() {
    const bytes = packet.hex.match(/../g), width = narrow.matches ? 8 : 16, hex = paint(find("#hex"), packet.layers[layer].name);
    const layerAt = (at) => packet.layers.findIndex((l) => at >= l.at && at < l.at + l.len);
    const ascii = (byte) => { const n = parseInt(byte, 16); return n > 31 && n < 127 ? String.fromCharCode(n) : "."; };
    hex.replaceChildren();
    for (let row = 0; row < bytes.length; row += width) {
      const end = Math.min(row + width, bytes.length), runs = [];
      for (let at = row; at < end; at++) {
        const i = layerAt(at);
        if (runs.at(-1)?.i === i) runs.at(-1).to = at + 1;
        else runs.push({ i, from: at, to: at + 1 });
      }
      const part = (text, i) => {
        const span = make("span", text, { className: i === layer ? "on" : "" });
        if (i >= 0) span.addEventListener("click", () => showLayer(i));
        return span;
      };
      hex.append(`${row.toString(16).padStart(4, "0")}  `);
      runs.forEach((run, n) => hex.append(n ? " " : "", part(bytes.slice(run.from, run.to).join(" "), run.i)));
      hex.append(" ".repeat((width - end + row) * 3 + 2));
      for (const run of runs) hex.append(part(bytes.slice(run.from, run.to).map(ascii).join(""), run.i));
      hex.append("\n");
    }
  }

  search.addEventListener("input", showList);
  narrow.addEventListener("change", showBytes);
  showList();
  showPacket();
  find("#explorer").hidden = false;
}

if (navigator.clipboard) {
  for (const code of document.querySelectorAll(".console > code")) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    button.textContent = "Copy";
    button.setAttribute("aria-live", "polite");
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = "Copied";
      } catch {
        getSelection().selectAllChildren(code);
        button.textContent = "Selected";
      }
      setTimeout(() => { button.textContent = "Copy"; }, 2000);
    });
    code.after(button);
  }
}
