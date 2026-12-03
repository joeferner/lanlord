/**
 * Copy text to the clipboard.
 *
 * `navigator.clipboard` only exists in a secure context (HTTPS or localhost),
 * and lanlord is usually opened over plain HTTP at a LAN address, where it is
 * undefined. There we fall back to selecting a hidden textarea and running
 * `document.execCommand("copy")`: deprecated, but still supported by every
 * major browser and allowed outside secure contexts during a user click.
 *
 * `near` is where the textarea goes. Pass the clicked element so it lands
 * inside any open dialog or sheet: their focus traps would pull focus back
 * from a textarea appended to `<body>`, and the copy would come up empty.
 */
export async function copyText(text: string, near?: HTMLElement | null): Promise<void> {
  if (window.isSecureContext && navigator.clipboard) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.cssText = "position:fixed;top:0;left:0;width:1px;height:1px;padding:0;border:0;opacity:0;";
  const parent = near?.parentElement ?? document.body;
  const previous = document.activeElement as HTMLElement | null;
  parent.appendChild(area);
  try {
    area.focus({ preventScroll: true });
    area.select();
    area.setSelectionRange(0, text.length);
    if (!document.execCommand("copy")) throw new Error("Copy failed");
  } finally {
    area.remove();
    previous?.focus({ preventScroll: true });
  }
}
