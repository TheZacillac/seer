// Draws one MCP Apps card in node and prints it as text, pills as
// `[text|tone]`. Reads {html, payload} from stdin. A DOM of just the calls
// the views make: no layout, no events.
"use strict";
const { html, payload } = JSON.parse(require("fs").readFileSync(0, "utf8"));

class Node {
  constructor() {
    this.children = [];
    this.style = { setProperty() {} };
    this.className = "";
  }
  append(...nodes) { this.children.push(...nodes); }
  setAttribute() {}
  addEventListener() {}
  get rendered() {
    const text = this.text ?? this.children.map((c) => c.rendered).join(" ");
    return this.className.startsWith("pill") ? `[${text}|${this.className.slice(5)}]` : text;
  }
}
const textNode = (text) => Object.assign(new Node(), { text });
const document = {
  createElement: () => new Node(),
  createElementNS: () => new Node(),
  createTextNode: textNode,
  documentElement: new Node(),
  body: new Node(),
  getElementById: () => ({ replaceChildren() {} }),
};
const window = { addEventListener() {}, parent: { postMessage() {} }, innerWidth: 1 };
class ResizeObserver { observe() {} }

const script = html.slice(html.indexOf("<script>") + 8, html.lastIndexOf("</script>"));
const draw = new Function(
  "document", "window", "Node", "ResizeObserver", "requestAnimationFrame",
  `${script}\nreturn draw;`,
)(document, window, Node, ResizeObserver, () => {});
const nodes = [draw(payload)].flat(9).filter(Boolean);
console.log(nodes.map((n) => n.rendered ?? n).join(" ").replace(/\s+/g, " "));
