// Types for the dashboard's JavaScript check (tsconfig.json, #17). Nothing
// here ships: torii serves the .js files as written.

// What the page's scripts share through `window`.
interface Window {
  /** A NIP-07 browser extension. */
  nostr?: any;
  /** The NIP-46 remote signer this page connected, if any (signer.js). */
  toriiSigner?: any;
  toriiNip46: any;
  toriiHaven: any;
  toriiCircle: any;
  toriiCircleChanged?: () => void;
}
declare var toriiNip46: any;
declare var toriiCircle: any;
declare var toriiCircleChanged: (() => void) | undefined;

// noble-secp256k1, which torii serves in the same function as signer.js
// (dashboard/mod.rs, SIGNER_JS).
declare const schnorr: any;
declare const getSharedSecret: any;
declare const utils: any;

// The page reads HTML properties off what it queries and off event targets,
// all of which are its own HTML elements. Declaring the ones it uses keeps
// this first check lenient; tightening means casting at each query instead.
interface Element {
  dataset: DOMStringMap;
  hidden: boolean | 'until-found';
  onclick: ((this: GlobalEventHandlers, ev: MouseEvent) => any) | null;
  value: string;
  checked: boolean;
  disabled: boolean;
  title: string;
  style: CSSStyleDeclaration;
  focus(): void;
  click(): void;
}
interface EventTarget {
  closest(selectors: string): any;
  classList: DOMTokenList;
  click(): void;
}
interface HTMLElement {
  value: string;
  checked: boolean;
  disabled: boolean;
  src: string;
  href: string;
  width: number;
  height: number;
  files: FileList;
  getContext(id: '2d'): CanvasRenderingContext2D;
}
interface GlobalEventHandlers {
  disabled: boolean;
}
interface Error {
  server?: boolean;
}
