/** Test helper: narrows a DOM query result, failing with a message that names what was missing. */
export function requireElement<T extends Element>(
  value: T | null | undefined,
  what: string,
): T {
  if (value === null || value === undefined) {
    throw new Error(`Expected ${what} to be in the document, but it was not found`);
  }
  return value;
}

export function requireSelector<T extends Element = HTMLElement>(selector: string): T {
  return requireElement(document.querySelector<T>(selector), `an element matching ${selector}`);
}

export interface LayoutStub {
  /** Restores the real layout methods. */
  (): void;
  /** Changes the stubbed widths (the next measurement sees them). */
  set(renderedWidths: Record<string, number | "style">, clientWidth: number): void;
}

/**
 * jsdom does no layout. Stubs `getBoundingClientRect().width`: elements whose id is in
 * `renderedWidths` get that (fractional) width and every other element, which includes the body
 * row, gets `rowWidth`. Call the result to restore; `set` changes the widths, as a window resize
 * would.
 */
export function stubLayout(initialWidths: Record<string, number | "style">, initialClientWidth: number): LayoutStub {
  let renderedWidths: Record<string, number | "style"> = initialWidths;
  let clientWidth = initialClientWidth;
  const proto = HTMLElement.prototype;
  const originalRect = proto.getBoundingClientRect;
  const originalClient = Object.getOwnPropertyDescriptor(Element.prototype, "clientWidth");
  proto.getBoundingClientRect = function getBoundingClientRect(this: HTMLElement) {
    const configured = renderedWidths[this.id] ?? clientWidth;
    // "style" follows the element's own inline width, as a real layout would when the cap is not
    // binding, so a stored-width change is visible to the next measurement.
    const width = configured === "style" ? Number.parseFloat(this.style.width) || 0 : configured;
    return { width, height: 0, top: 0, left: 0, right: width, bottom: 0, x: 0, y: 0, toJSON() {} };
  };
  Object.defineProperty(Element.prototype, "clientWidth", {
    configurable: true,
    get: () => clientWidth,
  });
  const restore = () => {
    proto.getBoundingClientRect = originalRect;
    if (originalClient) Object.defineProperty(Element.prototype, "clientWidth", originalClient);
    else delete (Element.prototype as unknown as Record<string, unknown>).clientWidth;
  };
  return Object.assign(restore, {
    set(widths: Record<string, number | "style">, client: number) {
      renderedWidths = widths;
      clientWidth = client;
    },
  });
}

/** Give the grouped virtualizer a viewport in jsdom without changing row measurements. */
export function stubGroupedViewport(height: number): () => void {
  const proto = Element.prototype;
  const originalHeight = Object.getOwnPropertyDescriptor(proto, "clientHeight");
  const originalWidth = Object.getOwnPropertyDescriptor(proto, "clientWidth");
  if (!originalHeight?.get || !originalWidth?.get) throw new Error("Missing DOM viewport getters");
  const viewport = (size: number, original: () => number) => ({
    configurable: true,
    get(this: Element) {
      return this.hasAttribute("data-evtx-grouped-scroller") ? size : original.call(this);
    },
  });
  Object.defineProperties(proto, {
    clientHeight: viewport(height, originalHeight.get),
    clientWidth: viewport(1200, originalWidth.get),
  });
  return () => {
    Object.defineProperties(proto, { clientHeight: originalHeight, clientWidth: originalWidth });
  };
}
