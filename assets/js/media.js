(() => {
  const $ = selector => document.querySelector(selector);
  const grid = $('#mediaGrid');
  const status = $('#mediaStatus');
  const details = $('#mediaDetails');
  const all = $('#allImages');
  const unused = $('#unusedImages');
  const removeUnused = $('#removeUnused');
  const more = $('#moreImages');
  const site = $('meta[name=kitty-site]').content;
  const size = bytes => bytes < MiB ? `${Math.ceil(bytes / 1024)} KB` : `${+(bytes / MiB).toFixed(1)} MB`;
  const isUnused = image => !image.uses?.length;
  let images, visible, shown, busy = false;

  function describe(image) {
    if (isUnused(image)) return 'Unused';
    const count = image.uses.filter(use => use.id).length;
    return count ? `${count} ${count === 1 ? 'entry' : 'entries'}` : 'In use';
  }

  function inspect(image, src) {
    details.querySelector('img').src = src;
    details.querySelector('p').textContent = `${size(image.bytes)} · ${describe(image)}`;
    const list = details.querySelector('ul');
    list.replaceChildren();
    list.hidden = isUnused(image);
    for (const use of image.uses || []) {
      const item = document.createElement('li');
      const title = use.title || 'Untitled';
      if (use.id && !use.trash) {
        const link = document.createElement('a');
        link.href = '/dashboard/entry/' + use.id;
        link.textContent = title;
        item.append(link, ' · ' + use.versions.join(', '));
      } else item.textContent = use.trash ? `${title} (Trash)` : title;
      list.append(item);
    }
    $('#removeImage').hidden = !isUnused(image);
    $('#removeImage').onclick = () => remove([image]);
    details.showModal();
  }

  function showMore() {
    for (const image of visible.slice(shown, shown + 24)) {
      const button = document.createElement('button');
      button.type = 'button';
      const thumbnail = new Image();
      thumbnail.loading = 'lazy';
      thumbnail.alt = `Image ${++shown}`;
      thumbnail.src = '/dashboard/media/' + image.name;
      const label = document.createElement('small');
      label.textContent = describe(image);
      button.append(thumbnail, size(image.bytes), label);
      button.onclick = () => inspect(image, thumbnail.src);
      grid.append(button);
    }
    more.hidden = shown === visible.length;
  }

  function render(onlyUnused) {
    const free = images.filter(isUnused);
    visible = onlyUnused ? free : images;
    all.setAttribute('aria-pressed', !onlyUnused);
    unused.setAttribute('aria-pressed', onlyUnused);
    unused.textContent = `Unused (${free.length})`;
    removeUnused.hidden = !onlyUnused || !free.length;
    $('#mediaTools').hidden = !images.length;
    status.textContent = !images.length ? 'No images uploaded yet.' : !visible.length ? 'All images are in use.' : '';
    grid.replaceChildren();
    shown = 0;
    showMore();
  }

  async function load() {
    if (location.hash !== '#media' || busy) return;
    busy = true;
    status.textContent = 'Loading images…';
    try {
      const response = await fetch('/dashboard/media', {redirect: 'error'});
      if (!response.ok) throw Error();
      const data = await response.json();
      images = data.images;
      const bytes = images.reduce((sum, image) => sum + image.bytes, 0);
      $('#mediaUsage output').textContent = `${size(bytes)} of ${size(data.limit)} used`;
      $('#mediaUsage progress').max = data.limit;
      $('#mediaUsage progress').value = bytes;
      $('#mediaUsage').hidden = false;
      render(unused.getAttribute('aria-pressed') === 'true');
    } catch {
      status.textContent = 'Could not load images. Reconnect and refresh this page.';
    } finally {
      busy = false;
    }
  }

  async function remove(selection) {
    if (busy || !selection.length) return;
    const bytes = selection.reduce((sum, image) => sum + image.bytes, 0);
    const what = selection.length === 1 ? 'this unused image' : `${selection.length} unused images`;
    if (!confirm(`Remove ${what} (${size(bytes)}) from your library? Sync other devices first. Offline drafts may still need these images. Earlier backups keep their copies.`)) return;
    details.close();
    busy = true;
    $('#mediaTools').inert = grid.inert = true;
    status.textContent = 'Removing images…';
    try {
      if (library.enabled && (await library.store.summary()).some(row => row.dirty)) {
        throw Error('Sync your drafts on this device before removing images.');
      }
      const body = new URLSearchParams();
      for (const image of selection) body.append('name', image.name);
      const response = await fetch('/dashboard/media/remove', {
        method: 'POST', body, redirect: 'error',
        headers: {'X-CSRF-Token': $('meta[name=csrf-token]').content, 'X-Kitty-Site': site}
      });
      if (!response.ok) throw Error(await response.text());
      if (library.enabled) await library.store.removePhotos?.(selection.map(image => image.name.slice(0, -5)));
    } catch (error) {
      status.textContent = error instanceof TypeError ? 'Reconnect and refresh Media to check your images.' : error.message;
      return;
    } finally {
      busy = false;
      $('#mediaTools').inert = grid.inert = false;
    }
    await load();
  }

  all.onclick = () => render(false);
  unused.onclick = () => render(true);
  more.onclick = showMore;
  removeUnused.onclick = () => remove(images.filter(isUnused));
  $('#closeImage').onclick = () => details.close();
  window.addEventListener('hashchange', load);
  load();
})();
