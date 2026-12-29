(() => {
  const starters = {
    book: {author: 'text', finished_date: 'date', rating: 'number', website: 'url'},
    movie: {director: 'text', rating: 'number', watched_date: 'date'},
    recipe: {prep_minutes: 'number', servings: 'number', source: 'url'}
  };
  const rowTemplate = document.querySelector('#fieldRow');
  const newType = document.querySelector('#newType');
  const choices = document.querySelector('.starters');
  choices.hidden = false;
  newType.querySelector('summary').hidden = true;

  for (const form of document.querySelectorAll('#types form')) {
    const fields = form.elements.fields;
    const rows = form.querySelector('.field-rows');
    const add = form.querySelector('.add-field');
    fields.parentElement.hidden = true;
    add.hidden = false;

    function addRow(name, kind, saved = false) {
      const row = rowTemplate.content.firstElementChild.cloneNode(true);
      const input = row.querySelector('input');
      const select = row.querySelector('select');
      const remove = row.querySelector('button');
      input.value = name.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase());
      if (saved) {
        input.dataset.key = name;
        input.title = name;
      }
      select.value = kind;
      input.readOnly = select.disabled = remove.hidden = saved;
      remove.onclick = () => {
        row.remove();
        edited = true;
        add.focus();
      };
      rows.append(row);
      return input;
    }
    for (const pair of fields.value.split(',')) {
      if (!pair.trim()) continue;
      const [name, kind] = pair.trim().split(':');
      addRow(name, kind, true);
    }
    add.onclick = () => addRow('', 'text').focus();
    form.addEventListener('formdata', event => {
      const pairs = Array.from(rows.children, row => {
        const input = row.querySelector('input');
        const key = input.dataset.key || input.value.trim().toLowerCase().replace(/\s+/g, '_');
        return key + ':' + row.querySelector('select').value;
      });
      event.formData.set('fields', pairs.join(','));
    });

    let edited = false;
    if (!newType.contains(form)) continue;
    form.oninput = () => edited = true;
    const buttons = choices.querySelectorAll('button');
    function start(choice) {
      if (edited && !confirm('Discard this unfinished entry type?')) return;
      form.reset();
      edited = false;
      rows.replaceChildren();
      form.querySelector('output')?.remove();
      newType.open = !!choice;
      if (!choice) return buttons[0].focus();
      const name = choice.dataset.starter;
      form.elements.name.value = name;
      form.elements.prefix.value = name ? name + 's' : '';
      for (const [key, kind] of Object.entries(starters[name] || {})) addRow(key, kind);
      for (const key of ['show_fields', 'archive', 'feed', 'search']) form.elements[key].checked = !!name;
      form.elements.name.focus();
    }
    for (const choice of buttons) choice.onclick = () => start(choice);
    const cancel = document.querySelector('#cancelType');
    cancel.hidden = false;
    cancel.onclick = () => start(null);
  }
})();
