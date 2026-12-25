import { render } from "@solidjs/testing-library";
import type { Component } from "solid-js";
import { describe, expect, it } from "vitest";
import * as icons from "./icons";

const SVG = "http://www.w3.org/2000/svg";

// A shape created in the HTML namespace has the right markup but draws nothing, so the namespace is
// what tells a visible icon from an empty box.
describe("icons", () => {
  for (const [name, Icon] of Object.entries(icons) as [string, Component][]) {
    it(`${name} draws its shapes in the SVG namespace`, () => {
      const { container, unmount } = render(() => <Icon />);
      const svg = container.firstElementChild;
      expect(svg?.localName).toBe("svg");
      expect(svg?.getAttribute("viewBox")).toBe("0 0 24 24");
      expect(svg?.getAttribute("aria-hidden")).toBe("true");
      const shapes = [...(svg?.querySelectorAll("*") ?? [])];
      expect(shapes.length).toBeGreaterThan(0);
      expect([svg, ...shapes].map((node) => node?.namespaceURI)).toEqual(
        Array.from({ length: shapes.length + 1 }, () => SVG),
      );
      unmount();
    });
  }
});
