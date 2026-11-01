// Learning interactions are entirely local and do not connect to a running node.
(() => {
  const search = document.getElementById('chapter-search');
  const articles = [...document.querySelectorAll('[data-chapter]')];
  const links = [...document.querySelectorAll('aside nav a')];
  const status = document.getElementById('search-status');
  const noResults = document.getElementById('no-results');
  const contents = articles.map(a => a.textContent.toLocaleLowerCase());
  function filter() {
    const terms = search.value.trim().toLocaleLowerCase().split(/\s+/).filter(Boolean);
    let found = 0;
    articles.forEach((article,i) => {
      const match = terms.every(term => contents[i].includes(term));
      article.hidden = !match;
      links[i].hidden = !match;
      if (match) found++;
    });
    status.textContent = terms.length ? `${found} of ${articles.length} pages match` : `${articles.length} connected pages`;
    noResults.hidden = found !== 0;
  }
  search.addEventListener('input',filter);
  document.getElementById('clear-search').addEventListener('click',() => { search.value='';filter();search.focus(); });
  document.addEventListener('click',event => {
    const link=event.target.closest('a[href^="#"]');
    if(!link) return;
    const target=document.getElementById(decodeURIComponent(link.hash.slice(1)));
    const article=target?.closest('[data-chapter]');
    if(article?.hidden) { search.value='';filter(); }
  });
  const stages=JSON.parse(document.getElementById('stage-data').textContent);
  const buttons=[...document.querySelectorAll('[data-stage]')];
  buttons.forEach(button => button.addEventListener('click',() => {
    const index=Number(button.dataset.stage);
    buttons.forEach(b=>b.setAttribute('aria-pressed',String(b===button)));
    document.getElementById('stage-detail').textContent=`${stages[index][0]} · ${stages[index][1]}: ${stages[index][2]}`;
  }));
  const admission=[...document.querySelectorAll('[id^="admit-"]')];
  function evaluate() {
    const failed=admission.filter(input=>!input.checked).map(input=>input.parentElement.textContent.trim());
    document.getElementById('admission-result').textContent=failed.length
      ? `Reject this requested use: required condition(s) not established — ${failed.join('; ')}. Existing effects and recovery still follow their own contract.`
      : 'All listed conditions hold: the target may attempt only the permitted action. Independent effect verification is still required.';
  }
  admission.forEach(input=>input.addEventListener('change',evaluate));
  document.getElementById('print-book').addEventListener('click',() => window.print());
})();
