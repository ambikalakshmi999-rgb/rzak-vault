let folder = 'documents';
document.querySelectorAll('[data-folder]').forEach(button => button.onclick = () => {
  folder = button.dataset.folder;
  render();
});
function render() {
  document.querySelectorAll('[data-folder]').forEach(button => button.setAttribute('aria-pressed',button.dataset.folder===folder));
  const list = rows(folder);
  let html = '<h2>'+escape(config.tables[folder].label)+'</h2>';
  if (folder === 'documents') {
    html += actionButton('create','Encrypt new document') + list.map(row => {
      const owner = row.data.Owner === state.name;
      return '<article class="file"><div><strong class="doc-title">'+escape(row.data.Title)+'</strong><br><small>'+
        escape(row.data.Owner+' · '+displayTime(row.data.Created))+'</small></div><div class="controls">'+
        actionButton('read','Preview',row)+(owner ? actionButton('share','Grant access',row)+actionButton('revoke','Revoke',row)+
        actionButton('remove','Delete',row) : '')+'</div></article>';
    }).join('');
  } else if (folder === 'grants') {
    html += list.map(({data}) => '<article class="file"><strong>'+escape(data.Document)+'</strong><span>'+
      escape(data.Recipient+' · '+displayTime(data.Granted))+'</span></article>').join('');
  } else {
    html += list.map(({data}) => '<article class="file"><div><strong>'+escape(data.Event)+'</strong><p>'+
      escape(data.Detail)+'</p></div><time>'+escape(displayTime(data.Time))+'</time></article>').join('');
  }
  $('#files').innerHTML = html + (list.length ? '' : '<p class="empty">No entries in this data source.</p>');
}
function preview(text,id) {
  editor.querySelector('h2').textContent = rows('documents').find(row => row.id===id)?.data.Title || 'Document preview';
  const content = document.createElement('pre');
  content.textContent = text;
  editor.querySelector('.dialog-body').replaceChildren(content);
  editor.showModal();
}
