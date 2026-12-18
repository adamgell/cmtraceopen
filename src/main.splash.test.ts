import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

it("loads splash CSS without triggering a Tauri style nonce", () => {
  const html = readFileSync("index.html", "utf8");
  const page = new DOMParser().parseFromString(html, "text/html");
  // A static style nonce would block the runtime reset and Fluent sheets.
  expect(page.querySelectorAll("style")).toHaveLength(0);
  expect(
    page.head.querySelector('link[rel~="stylesheet"][href="/src/splash.css"]'),
  ).not.toBeNull();

  const css = readFileSync("src/splash.css", "utf8");
  expect(css).toMatch(/#splash\s*\{[^}]*position:\s*fixed/);
  expect(css).toMatch(/#splash\.fade-out\s*\{[^}]*opacity:\s*0/);
});
