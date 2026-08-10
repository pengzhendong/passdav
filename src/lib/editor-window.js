export const EDITOR_WINDOW_MIN_HEIGHT = 420;
export const EDITOR_WINDOW_MAX_HEIGHT = 760;
export const EDITOR_WINDOW_INITIAL_HEIGHT = 600;
export const EDITOR_WINDOW_SCREEN_MARGIN = 24;

export function calculateEditorWindowHeight({
  contentHeight,
  frameHeight = 0,
  availableHeight = EDITOR_WINDOW_MAX_HEIGHT + EDITOR_WINDOW_SCREEN_MARGIN,
} = {}) {
  const available = Number.isFinite(availableHeight)
    ? availableHeight
    : EDITOR_WINDOW_MAX_HEIGHT + EDITOR_WINDOW_SCREEN_MARGIN;
  const upperBound = Math.max(
    EDITOR_WINDOW_MIN_HEIGHT,
    Math.min(EDITOR_WINDOW_MAX_HEIGHT, available - EDITOR_WINDOW_SCREEN_MARGIN),
  );
  const desired = (Number(contentHeight) || 0) + Math.max(0, Number(frameHeight) || 0);
  return Math.round(Math.min(upperBound, Math.max(EDITOR_WINDOW_MIN_HEIGHT, desired)));
}
