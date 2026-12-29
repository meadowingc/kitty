function toggleTask(line) {
  const [start, indent, marker, space] = /^([ \t]*)(?:([-+*]|\d{1,9}[.)])([ \t]+|$))?/.exec(line);
  const text = line.slice(start.length);
  const prefix = indent + (marker || '-') + (space || ' ');
  if (/^\[[ xX]\](?=[ \t]|$)/.test(text)) {
    return prefix + (text[1] === ' ' ? '[x]' : '[ ]') + text.slice(3);
  }
  return prefix + '[ ] ' + text;
}

document.querySelector('#paper').addEventListener('keydown', e => {
  if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || e.isComposing) return;
  const input = e.target;
  if (!(input instanceof HTMLTextAreaElement)) return;
  if (e.key.toLowerCase() === 'l') {
    const editor = OverType.getInstance(e.currentTarget);
    if (editor?.textarea !== input || !editor._replaceSelectedLines) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    // Use OverType's indentation helper to preserve selection and undo.
    const block = input.value.slice(input.selectionStart, input.selectionEnd).includes('\n');
    editor._replaceSelectedLines(line => block && !line.trim() ? line : toggleTask(line));
    return;
  }
  // As in Wordsmith, pressing the shortcut just inside a closing marker
  // leaves the span. Let OverType handle selections and empty pairs.
  const pos = input.selectionStart;
  if (pos !== input.selectionEnd) return;
  const marker = {b: '**', i: '_'}[e.key.toLowerCase()];
  if (!marker || !input.value.startsWith(marker, pos)) return;
  const left = input.value.slice(input.value.lastIndexOf('\n', pos - 1) + 1, pos);
  const start = left.lastIndexOf(marker);
  if (start < 0 || start + marker.length === left.length || /\s$/.test(left) ||
      left[start - 1] === '\\' || left[start + marker.length] === marker[0]) return;
  e.preventDefault();
  e.stopImmediatePropagation();
  input.setSelectionRange(pos + marker.length, pos + marker.length);
}, true);
