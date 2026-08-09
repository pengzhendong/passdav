const svgDataUrl = (svg) => `data:image/svg+xml,${encodeURIComponent(svg)}`;

// Field icons intentionally use an original PassDav mark. The rendering and
// placement model follows KeePassXC-Browser, while avoiding a copied logo.
export const LOGIN_ICON_SVG = svgDataUrl(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
    '<circle cx="16" cy="16" r="14" fill="#FFFFFF" stroke="#059669" stroke-width="2"/>' +
    '<path d="M16 6 24 9v7c0 5.3-3.3 8.8-8 10.8C11.3 24.8 8 21.3 8 16V9z" fill="#10B981"/>' +
    '<path d="M12 15v-2.5a4 4 0 0 1 8 0V15" fill="none" stroke="#F8FAFC" stroke-width="2.3" stroke-linecap="round"/>' +
    '<rect x="10.5" y="14" width="11" height="8" rx="2.5" fill="#F8FAFC"/>' +
    '<circle cx="16" cy="17" r="1.4" fill="#111827"/><path d="M16 17v2.5" stroke="#111827" stroke-width="1.5" stroke-linecap="round"/>' +
  '</svg>',
);

export const TOTP_ICON_SVG = svgDataUrl(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-icon="totp">' +
    '<path d="M6.5 6.5h19A3.5 3.5 0 0 1 29 10v10a3.5 3.5 0 0 1-3.5 3.5H22v4l-5-4H6.5A3.5 3.5 0 0 1 3 20V10a3.5 3.5 0 0 1 3.5-3.5Z" fill="#10B981" stroke="#047857" stroke-width="1.8" stroke-linejoin="round"/>' +
    '<circle cx="10" cy="15" r="2" fill="#FFFFFF"/>' +
    '<circle cx="16" cy="15" r="2" fill="#FFFFFF"/>' +
    '<circle cx="22" cy="15" r="2" fill="#FFFFFF"/>' +
  '</svg>',
);

export function calculateFieldIconSize(fieldHeight) {
  const height = Number(fieldHeight) || 0;
  return Math.max(14, Math.min(24, height - 4));
}
