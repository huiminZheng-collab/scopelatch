/* ScopeLatch English conference deck with offline Chinese speaker notes (N). */
(function () {
  'use strict';
  const startupError = document.getElementById('startup-error');
  if (!window.Reveal || !window.katex) {
    startupError.hidden = false;
    return;
  }

  const mathErrors = [];
  document.querySelectorAll('[data-math]').forEach(function (element) {
    try {
      katex.render(element.dataset.math, element, {
        displayMode: element.dataset.display === 'true',
        throwOnError: true,
        strict: 'error',
        output: 'htmlAndMathml'
      });
    } catch (error) {
      element.textContent = element.dataset.math;
      element.classList.add('math-error');
      mathErrors.push(String(error));
    }
  });
  window.ScopeLatchMathErrors = mathErrors;

  document.querySelectorAll('section[data-note]').forEach(function (slide) {
    const notes = slide.querySelector('aside.notes');
    const entry = (window.ScopeLatchNotes || {})[slide.dataset.note];
    if (!notes || !entry) return;
    const speechText = typeof entry === 'string' ? entry : (entry.speech || '');
    const tipText = typeof entry === 'object' && entry.tips ? entry.tips : '';
    speechText.split(/\n\s*\n/).forEach(function (paragraph) {
      const p = document.createElement('p');
      p.textContent = paragraph.replace(/\n/g, ' ').trim();
      if (p.textContent) notes.appendChild(p);
    });
    if (tipText) {
      const tipDiv = document.createElement('div');
      tipDiv.className = 'note-tip';
      tipDiv.textContent = '【讲述提示】' + tipText.replace(/\n/g, ' ').trim();
      notes.appendChild(tipDiv);
    }
  });

  const notesDialog = document.getElementById('notes-dialog');
  const helpDialog = document.getElementById('help-dialog');
  const dialogs = [notesDialog, helpDialog];
  const mainCount = document.querySelectorAll('section[data-main]').length;
  const pageNumber = document.getElementById('deck-page');

  function showDialog(dialog) {
    dialogs.forEach(function (other) {
      if (other !== dialog && other.open) other.close();
    });
    Reveal.configure({ keyboard: false });
    document.body.classList.add('notes-open');
    if (!dialog.open) dialog.showModal();
    dialog.querySelector('.close-dialog').focus();
  }

  function populateNotes() {
    const slide = Reveal.getCurrentSlide();
    if (!slide) return;
    const notes = slide.querySelector('aside.notes');
    document.getElementById('notes-title').textContent = (slide.dataset.title || 'Slide') + ' · 中文讲词';
    const content = document.getElementById('notes-content');
    content.replaceChildren();
    if (notes && notes.children.length > 0) {
      Array.from(notes.children).forEach(function (child) {
        content.appendChild(child.cloneNode(true));
      });
    } else if (notes && notes.textContent.trim()) {
      const p = document.createElement('p');
      p.textContent = notes.textContent.trim();
      content.appendChild(p);
    }
  }

  function toggleNotes() {
    if (notesDialog.open) {
      notesDialog.close();
      return;
    }
    populateNotes();
    showDialog(notesDialog);
  }

  notesDialog.addEventListener('keydown', function (event) {
    if (event.key === 'ArrowRight') {
      event.preventDefault();
      Reveal.next();
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault();
      Reveal.prev();
    } else if (event.key === 'n' || event.key === 'N') {
      event.preventDefault();
      notesDialog.close();
    }
  });

  dialogs.forEach(function (dialog) {
    dialog.querySelector('.close-dialog').addEventListener('click', function () {
      dialog.close();
    });
    dialog.addEventListener('close', function () {
      if (!dialogs.some(function (item) { return item.open; })) {
        document.body.classList.remove('notes-open');
        Reveal.configure({ keyboard: true });
      }
    });
  });

  document.getElementById('notes-button').addEventListener('click', toggleNotes);
  document.getElementById('overview-button').addEventListener('click', function () {
    Reveal.toggleOverview();
  });
  document.getElementById('fragments-button').addEventListener('click', function () {
    document.body.classList.toggle('show-all-fragments');
  });
  document.getElementById('help-button').addEventListener('click', function () {
    showDialog(helpDialog);
  });

  function updatePage() {
    const slide = Reveal.getCurrentSlide();
    pageNumber.textContent = slide.dataset.backup
      ? 'Backup ' + slide.dataset.backup
      : String(slide.dataset.main).padStart(2, '0') + ' / ' + mainCount;
    if (notesDialog.open) {
      populateNotes();
    }
  }

  Reveal.initialize({
    width: 1440,
    height: 810,
    margin: 0.025,
    minScale: 0.2,
    maxScale: 2,
    center: false,
    hash: true,
    respondToHashChanges: true,
    navigationMode: 'default',
    transition: 'fade',
    transitionSpeed: 'fast',
    backgroundTransition: 'none',
    controls: true,
    controlsTutorial: false,
    progress: true,
    slideNumber: false,
    overview: true,
    touch: true,
    help: false,
    autoSlide: 0,
    pdfSeparateFragments: false,
    plugins: window.RevealNotes ? [RevealNotes] : []
  }).then(function () {
    updatePage();
    Reveal.on('slidechanged', updatePage);
    Reveal.addKeyBinding({ keyCode: 78, key: 'N', description: 'Toggle Chinese Speaker Notes' }, toggleNotes);
    Reveal.addKeyBinding({ keyCode: 79, key: 'O', description: 'Slide Overview' }, function () {
      Reveal.toggleOverview();
    });
    Reveal.addKeyBinding({ keyCode: 86, key: 'V', description: 'Toggle All Fragments Visible' }, function () {
      document.body.classList.toggle('show-all-fragments');
    });
    Reveal.addKeyBinding({ keyCode: 191, key: '?', description: 'Keyboard Shortcuts' }, function () {
      showDialog(helpDialog);
    });
    if (new URLSearchParams(location.search).get('all') === '1') {
      document.body.classList.add('show-all-fragments');
    }
    Reveal.layout();
    window.ScopeLatchDeckReady = true;
  }).catch(function (error) {
    startupError.hidden = false;
    startupError.textContent += ' ' + String(error);
  });
})();
