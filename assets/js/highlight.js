(() => {
  const keywords = new Set('and break do else elseif end false for function goto if in local nil not or repeat return then true until while'.split(' '));
  const helpers = new Set('args entry site snippets posts archive emit json_script string table math ipairs pairs tostring tonumber type'.split(' '));
  const token = /--|\[(=*)\[|"(?:\\[\s\S]|[^"\\\n])*"?|'(?:\\[\s\S]|[^'\\\n])*'?|[a-zA-Z_]\w*|0[xX][\da-fA-F]+(?:\.[\da-fA-F]*)?(?:[pP][+-]?\d+)?|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|\s+|./gy;

  function lua(text, add) {
    token.lastIndex = 0;
    while (token.lastIndex < text.length) {
      const match = token.exec(text);
      const value = match[0];
      let kind = '';
      if (value === '--' || match[1] !== undefined) {
        const comment = value === '--';
        const bracket = comment ? /^\[(=*)\[/.exec(text.slice(token.lastIndex)) : match;
        const end = bracket ? `]${bracket[1]}]` : '\n';
        const close = text.indexOf(end, token.lastIndex + (comment && bracket ? bracket[0].length : 0));
        token.lastIndex = close < 0 ? text.length : close + (bracket ? end.length : 0);
        kind = comment ? 'comment' : 'string';
      } else if (/^['"]/.test(value)) kind = 'string';
      else if (/^(?:\d|\.\d)/.test(value)) kind = 'number';
      else if (keywords.has(value)) kind = 'keyword';
      else if (helpers.has(value) || (/^\w/.test(value) && /^[({]/.test(text[token.lastIndex]))) kind = 'helper';
      add(text.slice(match.index, token.lastIndex), kind);
    }
  }

  function append(parent, text, kind) {
    if (!text) return;
    if (!kind) {
      parent.append(text);
      return;
    }
    const span = document.createElement('span');
    span.className = 'lua-' + kind;
    span.textContent = text;
    parent.append(span);
  }

  // Mask tags and wiki links before Markdown parses operators such as * or _, then restore
  // their exact text in the display layer. Never edit the underlying textarea.
  function highlightMarkdown(preview, source, enableLua, wikiLink) {
    if (!source.includes('[[') && !(enableLua && source.includes('<%'))) return;
    const marker = '\uE000' + (source.match(/\uE000+/g) || []).reduce((longest, run) => run.length > longest.length ? run : longest, '');
    const parts = [];
    const opener = /^(?: {0,3}> ?)* {0,3}(`{3,}|~{3,}).*$|^(?: {4}|\t).*|`+|<%%|<%=?|(?<!\\)\[\[([^[\]\n|#]+)(?:#[^|\]\n]*)?(?:\|[^\]\n]+)?\]\]/gm;
    let masked = '', from = 0, match;
    while ((match = opener.exec(source))) {
      const start = match.index, value = match[0];
      if (match[1]) {
        const fence = match[1];
        const end = new RegExp(`^(?: {0,3}> ?)* {0,3}${fence[0]}{${fence.length},}[ \\t]*$`, 'gm');
        end.lastIndex = opener.lastIndex;
        if (!end.exec(source)) break;
        opener.lastIndex = end.lastIndex;
        continue;
      }
      if (value.startsWith('`')) {
        const end = new RegExp('(?<!`)' + value + '(?!`)', 'g');
        end.lastIndex = opener.lastIndex;
        if (end.exec(source)) opener.lastIndex = end.lastIndex;
        continue;
      }
      if (match[2]) {
        masked += source.slice(from, start) + marker + parts.length + marker;
        parts.push(wikiLink(value, match[2], start));
        from = opener.lastIndex;
        continue;
      }
      if (!enableLua || !value.startsWith('<%') || value === '<%%') continue;
      const close = source.indexOf('%>', start + 2);
      const lineEnd = close < 0 ? source.indexOf('\n', start) : close;
      const end = lineEnd < 0 ? source.length : lineEnd;
      masked += source.slice(from, start);
      let line;
      function nextLine() {
        line = document.createDocumentFragment();
        masked += marker + parts.length + marker;
        parts.push(line);
      }
      nextLine();
      append(line, value, 'delimiter');
      lua(source.slice(opener.lastIndex, end), (text, kind) => {
        const lines = text.split('\n');
        lines.forEach((piece, i) => {
          if (i) { masked += '\n'; nextLine(); }
          append(line, piece, kind);
        });
      });
      if (close >= 0) append(line, '%>', 'delimiter');
      from = opener.lastIndex = end + (close < 0 ? 0 : 2);
    }
    if (!parts.length) return;
    const display = document.createElement('template');
    display.innerHTML = OverType.MarkdownParser.parse(masked + source.slice(from));
    const walker = document.createTreeWalker(display.content, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) {
      if (walker.currentNode.data.includes(marker)) nodes.push(walker.currentNode);
    }
    for (const node of nodes) {
      const fragments = node.data.split(marker);
      const content = document.createDocumentFragment();
      fragments.forEach((part, i) => {
        if (!(i % 2)) content.append(part);
        else {
          const line = parts[Number(part)];
          content.append(line.hasChildNodes() ? line : '\u00a0');
        }
      });
      node.replaceWith(content);
    }
    for (const fence of display.content.querySelectorAll('.code-fence')) {
      fence.style.display = 'block';
      fence.parentElement.classList.add('code-block-line');
    }
    preview.replaceChildren(display.content);
  }

  window.highlightMarkdown = highlightMarkdown;
  for (const input of document.querySelectorAll('textarea[data-lua-code]')) {
    const box = document.createElement('span');
    box.className = 'lua-editor';
    const layer = document.createElement('span');
    layer.setAttribute('aria-hidden', 'true');
    input.before(box);
    box.append(layer, input);
    function scroll() {
      layer.scrollTop = input.scrollTop;
      layer.scrollLeft = input.scrollLeft;
    }
    function paint() {
      const content = document.createDocumentFragment();
      lua(input.value, (text, kind) => append(content, text, kind));
      layer.replaceChildren(content, '\n');
      scroll();
    }
    input.addEventListener('input', paint);
    input.addEventListener('scroll', scroll);
    new ResizeObserver(() => {
      layer.style.width = input.clientWidth + 'px';
      scroll();
    }).observe(input);
    paint();
  }
})();
