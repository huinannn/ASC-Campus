/* Form enhancements: on-page validation messages, a styled account-type menu,
   and role-specific registration fields. Without JavaScript the pages fall back
   to the browser's built-in validation and a plain select, so nothing breaks. */
(function () {
  'use strict';

  var ERROR_ICON = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false">' +
    '<circle cx="12" cy="12" r="10" fill="none" stroke="currentColor" stroke-width="2"/>' +
    '<path d="M12 7v6M12 16.5v.5" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
  var CHECK_ICON = '<svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false">' +
    '<path d="m5 12.5 4.5 4.5L19 7.5" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  var CHEVRON_ICON = '<svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false">' +
    '<path d="m6 9 6 6 6-6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  /* ── Validation ─────────────────────────────────────────────── */

  function fieldLabel(field) {
    var label = field.id && document.querySelector('label[for="' + field.id + '"]');
    if (label) {
      var copy = label.cloneNode(true);
      Array.prototype.forEach.call(copy.querySelectorAll('.field-optional, .required-mark, svg'), function (n) { n.remove(); });
      var text = copy.textContent.trim();
      if (text) return text;
    }
    return field.getAttribute('aria-label') || 'This field';
  }

  function messageFor(field) {
    var v = field.validity;
    var d = field.dataset;
    var label = fieldLabel(field);
    if (v.valueMissing) {
      if (d.msgRequired) return d.msgRequired;
      if (field.type === 'file') return 'Choose a file to upload.';
      if (field.tagName === 'SELECT') return 'Choose an option for ' + label.toLowerCase() + '.';
      return label + ' is required.';
    }
    if (v.typeMismatch && field.type === 'email') return 'Enter a valid email address, like you@example.com.';
    if (v.patternMismatch) return d.msgPattern || label + ' is not in the right format.';
    if (v.tooShort) return label + ' must be at least ' + field.minLength + ' characters (you entered ' + field.value.length + ').';
    if (v.tooLong) return label + ' must be ' + field.maxLength + ' characters or fewer.';
    if (v.rangeUnderflow || v.rangeOverflow) return label + ' must be between ' + field.min + ' and ' + field.max + '.';
    if (v.stepMismatch) return label + ' must be a whole number.';
    if (v.badInput) return 'Enter a number for ' + label.toLowerCase() + '.';
    if (v.customError) return field.validationMessage;
    return label + ' is not valid.';
  }

  function checkMinDate(field) {
    // data-min: earliest allowed date; the field's original value is always allowed (editing an old assignment).
    if (!field.dataset.min) return;
    var tooEarly = field.value && field.value < field.dataset.min && field.value !== field.defaultValue;
    field.setCustomValidity(tooEarly ? (field.dataset.msgMin || 'Choose a later date.') : '');
  }

  function checkMatch(field) {
    checkMinDate(field);
    var other = field.dataset.match && document.getElementById(field.dataset.match);
    if (!other) return;
    var message = '';
    if (field.value && field.value !== other.value) message = field.dataset.msgMatch || 'The values do not match.';
    else if (!field.value && other.value && !field.required) message = field.dataset.msgRequired || 'Re-enter the value.';
    field.setCustomValidity(message);
  }

  function errorAnchor(field) {
    // Place the message after the visible control (the custom menu replaces a hidden select).
    // and after a password strength meter, so the meter stays right under its field.
    var anchor = field.parentNode.classList.contains('password-wrap') ? field.parentNode : field;
    var next = anchor.nextElementSibling;
    return next && (next.classList.contains('select-menu') || next.classList.contains('password-meter') || next.classList.contains('date-picker')) ? next : anchor;
  }

  function showError(field, text) {
    // A filled field with a live checklist already shows what is wrong; just mark it.
    if (field.dataset.checklist !== undefined && field.value) {
      var stale = document.getElementById(field.id + '-error');
      if (stale) stale.remove();
      field.setAttribute('aria-invalid', 'true');
      return;
    }
    var id = field.id ? field.id + '-error' : '';
    var error = id && document.getElementById(id);
    if (!error) {
      error = document.createElement('p');
      error.className = 'field-error';
      if (id) error.id = id;
      errorAnchor(field).insertAdjacentElement('afterend', error);
    }
    error.innerHTML = ERROR_ICON + '<span></span>';
    error.lastChild.textContent = text;
    autoHide(error, function () {
      // The message goes, but the field keeps its red border until it is fixed.
      var described = (field.getAttribute('aria-describedby') || '').split(' ')
        .filter(function (x) { return x && x !== id; });
      if (described.length) field.setAttribute('aria-describedby', described.join(' '));
      else field.removeAttribute('aria-describedby');
    });
    field.setAttribute('aria-invalid', 'true');
    var described = (field.getAttribute('aria-describedby') || '').split(' ').filter(Boolean);
    if (id && described.indexOf(id) === -1) described.unshift(id);
    if (described.length) field.setAttribute('aria-describedby', described.join(' '));
    syncMenuState(field);
  }

  /* Error messages fade out after 5 seconds; showing one again restarts its timer. */
  var HIDE_AFTER = 5000;
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function autoHide(el, onHidden, keep) {   // keep: hide it but leave it in the page for reuse
    clearTimeout(el._hideTimer);
    clearTimeout(el._removeTimer);
    el.classList.remove('is-hiding');
    el._hideTimer = setTimeout(function () {
      el.classList.add('is-hiding');
      el._removeTimer = setTimeout(function () {
        if (keep) { el.hidden = true; el.classList.remove('is-hiding'); } else { el.remove(); }
        if (onHidden) onHidden();
      }, reduceMotion ? 0 : 300);
    }, HIDE_AFTER);
  }

  function clearError(field) {
    var error = field.id && document.getElementById(field.id + '-error');
    if (error) error.remove();
    field.removeAttribute('aria-invalid');
    var described = (field.getAttribute('aria-describedby') || '').split(' ')
      .filter(function (x) { return x && x !== field.id + '-error'; });
    if (described.length) field.setAttribute('aria-describedby', described.join(' '));
    else field.removeAttribute('aria-describedby');
    syncMenuState(field);
  }

  function validateField(field) {
    if (field.disabled || !field.willValidate) { clearError(field); return true; }
    checkMatch(field);
    if (field.checkValidity()) { clearError(field); return true; }
    showError(field, messageFor(field));
    return false;
  }

  function enhanceValidation(form) {
    var fields = function () {
      return Array.prototype.filter.call(form.elements, function (el) {
        return el.willValidate && el.type !== 'hidden' && el.type !== 'submit' && el.type !== 'button';
      });
    };
    if (!fields().length) return;
    form.noValidate = true;   // replace the browser's popup bubbles with on-page messages
    var attempted = false;

    form.addEventListener('submit', function (event) {
      attempted = true;
      var firstInvalid = null;
      fields().forEach(function (field) {
        if (!validateField(field) && !firstInvalid) firstInvalid = field;
      });
      if (firstInvalid) {
        event.preventDefault();
        // Let a multi-step form switch to the step that holds the field.
        firstInvalid.dispatchEvent(new CustomEvent('form:reveal', { bubbles: true }));
        var target = firstInvalid.hidden ? errorAnchor(firstInvalid).querySelector('button') : firstInvalid;
        (target || firstInvalid).focus();
      }
    });

    // After the first submit attempt, update messages as the person fixes each field.
    function recheck(event) {
      var field = event.target;
      if (!field.willValidate) return;
      if (attempted || field.getAttribute('aria-invalid') === 'true') validateField(field);
      // Re-check a confirmation field when the value it must match changes.
      fields().forEach(function (other) {
        if (other.dataset.match === field.id && (attempted || other.getAttribute('aria-invalid') === 'true') && other.value) {
          validateField(other);
        }
      });
    }
    form.addEventListener('input', recheck);
    form.addEventListener('change', recheck);
    form.addEventListener('focusout', function (event) {
      if (attempted && event.target.willValidate) validateField(event.target);
    });
  }

  /* ── Styled select menu ─────────────────────────────────────── */

  function syncMenuState(select) {
    var menu = select.nextElementSibling;
    if (!menu || !(menu.classList.contains('select-menu') || menu.classList.contains('date-picker'))) return;
    menu.classList.toggle('is-invalid', select.getAttribute('aria-invalid') === 'true');
  }

  var menuCount = 0;

  function enhanceSelect(select) {
    menuCount += 1;
    var base = select.id || 'select-' + menuCount;
    // A blank-value option is the placeholder: shown on the button, never in the list.
    var options = Array.prototype.filter.call(select.options, function (o) { return o.value !== ''; });
    var label = select.id && document.querySelector('label[for="' + select.id + '"]');

    var menu = document.createElement('div');
    menu.className = 'select-menu';

    var trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.id = base + '-menu';
    trigger.className = 'select-trigger';
    trigger.setAttribute('aria-haspopup', 'listbox');
    trigger.setAttribute('aria-expanded', 'false');
    trigger.innerHTML = '<span class="select-value"></span><span class="select-chevron">' + CHEVRON_ICON + '</span>';

    var list = document.createElement('ul');
    list.className = 'select-options';
    list.id = base + '-listbox';
    list.setAttribute('role', 'listbox');
    list.tabIndex = -1;
    list.hidden = true;
    trigger.setAttribute('aria-controls', list.id);

    if (label) {
      if (!label.id) label.id = base + '-label';
      label.htmlFor = trigger.id;   // clicking the label focuses the menu button
      trigger.setAttribute('aria-labelledby', label.id + ' ' + trigger.id);
      list.setAttribute('aria-labelledby', label.id);
    }

    var items = options.map(function (option, i) {
      var li = document.createElement('li');
      li.id = base + '-option-' + i;
      li.setAttribute('role', 'option');
      li.className = 'select-option';
      li.dataset.value = option.value;
      li.innerHTML = '<span class="select-option-text"><strong></strong>' +
        (option.dataset.description ? '<small></small>' : '') + '</span><span class="select-check">' + CHECK_ICON + '</span>';
      li.querySelector('strong').textContent = option.textContent;
      if (option.dataset.description) li.querySelector('small').textContent = option.dataset.description;
      list.appendChild(li);
      return li;
    });

    menu.appendChild(trigger);
    menu.appendChild(list);
    select.insertAdjacentElement('afterend', menu);
    select.hidden = true;
    select.tabIndex = -1;

    var active = 0;

    function selectedItem() {
      return options.indexOf(select.options[select.selectedIndex]);
    }

    function render() {
      var index = selectedItem();
      var current = select.options[select.selectedIndex];
      trigger.querySelector('.select-value').textContent = current ? current.textContent : '';
      trigger.classList.toggle('is-placeholder', index === -1);
      items.forEach(function (li, i) { li.setAttribute('aria-selected', i === index ? 'true' : 'false'); });
    }

    function setActive(i) {
      active = (i + items.length) % items.length;
      items.forEach(function (li, n) { li.classList.toggle('is-active', n === active); });
      list.setAttribute('aria-activedescendant', items[active].id);
      items[active].scrollIntoView({ block: 'nearest' });
    }

    function open() {
      if (!list.hidden) return;
      list.hidden = false;
      menu.classList.add('is-open');
      trigger.setAttribute('aria-expanded', 'true');
      setActive(Math.max(selectedItem(), 0));
      list.focus();
    }

    function close(returnFocus) {
      if (list.hidden) return;
      list.hidden = true;
      menu.classList.remove('is-open');
      trigger.setAttribute('aria-expanded', 'false');
      if (returnFocus) trigger.focus();
    }

    function choose(i) {
      if (!options[i].selected) {
        options[i].selected = true;
        render();
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
      close(true);
    }

    trigger.addEventListener('click', function () { if (list.hidden) open(); else close(true); });
    trigger.addEventListener('keydown', function (e) {
      if (['ArrowDown', 'ArrowUp', 'Enter', ' '].indexOf(e.key) !== -1) { e.preventDefault(); open(); }
    });

    list.addEventListener('keydown', function (e) {
      switch (e.key) {
        case 'ArrowDown': e.preventDefault(); setActive(active + 1); break;
        case 'ArrowUp': e.preventDefault(); setActive(active - 1); break;
        case 'Home': e.preventDefault(); setActive(0); break;
        case 'End': e.preventDefault(); setActive(items.length - 1); break;
        case 'Enter': case ' ': e.preventDefault(); choose(active); break;
        case 'Escape': e.preventDefault(); close(true); break;
        case 'Tab': close(false); break;
        default:
          if (e.key.length === 1) {   // jump to the first option starting with the typed letter
            var key = e.key.toLowerCase();
            for (var n = 1; n <= items.length; n++) {
              var idx = (active + n) % items.length;
              if (options[idx].textContent.trim().toLowerCase().indexOf(key) === 0) { setActive(idx); break; }
            }
          }
      }
    });

    items.forEach(function (li, i) {
      li.addEventListener('mousemove', function () { if (active !== i) setActive(i); });
      li.addEventListener('click', function () { choose(i); });
    });

    list.addEventListener('focusout', function (e) {
      if (!menu.contains(e.relatedTarget)) close(false);
    });
    document.addEventListener('pointerdown', function (e) {
      if (!menu.contains(e.target)) close(false);
    });

    select.addEventListener('change', render);   // keep in sync with restored form state
    render();
  }

  /* ── Role-specific registration fields ──────────────────────── */

  function enhanceRoleFields(select) {
    var form = select.form;
    if (!form) return;
    var panels = form.querySelectorAll('[data-role-panel]');

    function update() {
      Array.prototype.forEach.call(panels, function (panel) {
        var show = panel.dataset.rolePanel === select.value;
        panel.hidden = !show;
        // Hidden fields are disabled so they are not validated or submitted.
        Array.prototype.forEach.call(panel.querySelectorAll('input, select, textarea'), function (field) {
          field.disabled = !show;
          if (field.dataset.requiredWhenShown !== undefined) field.required = show;
          if (!show) clearError(field);
        });
      });
    }

    select.addEventListener('change', update);
    update();
  }

  /* ── Password strength and checklist ────────────────────────── */
  /* Only the 12-128 character rule blocks submission (the server enforces it).
     Case, number and symbol are guidance that raises the rating; ASVS V6 advises
     against forcing them, and spaces stay allowed for passphrases. */

  var COMMON = ['password', 'passw0rd', '123456', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou',
    'abc123', '111111', '000000', 'monkey', 'dragon', 'football', 'sunshine', 'princess',
    'student', 'lecturer', 'campus', 'portal', 'university', 'secret'];
  var SEQUENCE = /(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv)/;

  function passwordChecks(value) {
    var lower = value.toLowerCase();
    return {
      length: value.length >= 12 && value.length <= 128,
      case: /[a-z]/.test(value) && /[A-Z]/.test(value),
      number: /[0-9]/.test(value),
      symbol: /[^A-Za-z0-9\s]/.test(value),
      common: !COMMON.some(function (w) { return lower.indexOf(w) !== -1; }) && !SEQUENCE.test(lower) && !/^(.)\1+$/.test(value)
    };
  }

  // 1 = weak, 2 = medium, 3 = strong.
  function strengthTier(value, checks) {
    if (!checks.length || !checks.common) return 1;
    var points = [checks.case, checks.number, checks.symbol, /\s/.test(value)].filter(Boolean).length +
      (value.length >= 16 ? 1 : 0) + (value.length >= 20 ? 1 : 0);
    return points <= 1 ? 1 : points <= 2 ? 2 : 3;
  }

  function enhancePasswordMeter(meter) {
    var field = document.getElementById(meter.dataset.passwordMeter);
    if (!field) return;
    var strength = document.querySelector('[data-strength-for="' + field.id + '"]');
    var rules = meter.querySelectorAll('[data-rule]');

    function update() {
      var value = field.value;
      if (meter.dataset.hideEmpty !== undefined) meter.hidden = !value;
      var checks = passwordChecks(value);
      if (strength) {
        strength.hidden = !value;
        if (value) {
          var tier = strengthTier(value, checks);
          strength.dataset.tier = tier;
          strength.querySelector('strong').textContent = !checks.length ? 'Too short' : ['Weak', 'Medium', 'Strong'][tier - 1];
        }
      }
      Array.prototype.forEach.call(rules, function (li) {
        var met = checks[li.dataset.rule];
        var state = value && met ? 'met' : value && li.dataset.warn !== undefined ? 'failed' : 'pending';
        li.dataset.state = state;
        // Warning rules only appear when the password breaks them.
        if (li.dataset.warn !== undefined) li.hidden = !(value && !met);
        li.querySelector('.sr-only').textContent = state === 'met' ? 'Done: ' : state === 'failed' ? 'Problem: ' : 'Not yet: ';
      });
      if (field.getAttribute('aria-invalid') === 'true' && field.checkValidity()) clearError(field);
    }

    field.addEventListener('input', update);
    update();
  }

  /* ── Show / hide password ───────────────────────────────────── */

  var EYE = '<svg viewBox="0 0 24 24" width="19" height="19" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
  var EYE_OFF = '<svg viewBox="0 0 24 24" width="19" height="19" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.6 5.1A10.4 10.4 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-2.6 3.6M6.6 6.6A17.4 17.4 0 0 0 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2M3 3l18 18"/></svg>';

  function enhancePasswordToggle(field) {
    var wrap = document.createElement('div');
    wrap.className = 'password-wrap';
    field.parentNode.insertBefore(wrap, field);
    wrap.appendChild(field);
    var button = document.createElement('button');
    button.type = 'button';
    button.className = 'password-toggle';
    button.setAttribute('aria-controls', field.id);
    wrap.appendChild(button);

    function render() {
      var shown = field.type === 'text';
      button.innerHTML = shown ? EYE_OFF : EYE;
      button.setAttribute('aria-label', shown ? 'Hide password' : 'Show password');
      button.setAttribute('aria-pressed', shown ? 'true' : 'false');
      button.title = shown ? 'Hide password' : 'Show password';
    }

    button.addEventListener('click', function () {
      field.type = field.type === 'password' ? 'text' : 'password';
      render();
    });
    // Never submit a password field as visible text left on screen.
    if (field.form) field.form.addEventListener('submit', function () { field.type = 'password'; render(); });
    render();
  }

  /* ── Security code: refresh in place and renew before expiry ── */
  /* Swapping the code without reloading keeps what the person typed in earlier
     steps. Renewal happens a little before the server-side expiry. */

  function enhanceCaptcha(link) {
    var form = link.closest('form');
    var url = link.dataset.refreshUrl;
    if (!form || !url || !window.fetch) return;
    var img = form.querySelector('.captcha-row img');
    var tokenField = form.querySelector('input[name="captcha_token"]');
    var input = form.querySelector('#captcha');
    var lifetime = (Number(link.dataset.expiresIn) || 300) * 1000;
    var margin = 15000;
    var timer = null;
    var deadline = 0;
    var busy = false;

    function schedule(ms) {
      clearTimeout(timer);
      deadline = Date.now() + ms;
      timer = setTimeout(function () { refresh(false); }, Math.max(ms - margin, 1000));
    }

    function refresh(userAsked) {
      if (busy) return;
      busy = true;
      link.classList.add('is-loading');
      fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' }, cache: 'no-store' })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (data) {
          tokenField.value = data.token;
          img.src = data.image;
          if (input) { input.value = ''; clearError(input); }
          schedule((data.expires_in || 300) * 1000);
          if (userAsked && input) input.focus();
        })
        .catch(function () {
          // Fall back to a full reload only when the person asked for a new code.
          if (userAsked) window.location.href = link.href;
        })
        .then(function () { busy = false; link.classList.remove('is-loading'); });
    }

    link.addEventListener('click', function (e) { e.preventDefault(); refresh(true); });
    // Background tabs delay timers; renew straight away if the code ran out meanwhile.
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden && Date.now() > deadline - margin) refresh(false);
    });
    schedule(lifetime);
  }

  /* ── Pop-up dialogs ([data-dialog-open] → <dialog id=...>) ──── */

  function enhanceDialogs() {
    var lastOpener = null;
    var ready = [];

    function setup(dialog) {
      if (ready.indexOf(dialog) !== -1) return;
      ready.push(dialog);
      Array.prototype.forEach.call(dialog.querySelectorAll('[data-dialog-close]'), function (b) {
        b.addEventListener('click', function () { dialog.close(); });
      });
      // A click on the dimmed backdrop (the dialog element itself) closes it.
      dialog.addEventListener('click', function (e) { if (e.target === dialog) dialog.close(); });
      dialog.addEventListener('close', function () {
        if (!document.querySelector('dialog[open]')) document.documentElement.classList.remove('dialog-open');
        if (lastOpener) lastOpener.focus();
      });
    }

    // Reply mode: "Reply to <name>", the original message quoted, and a "Send reply" button.
    function setReplyMode(dialog, opener) {
      var title = dialog.querySelector('h2[data-default]');
      var sub = dialog.querySelector('.dialog-head p[data-default]');
      var send = dialog.querySelector('button[type="submit"][data-default]');
      var quote = dialog.querySelector('.reply-quote');
      if (!title) return;
      var reply = !!opener;
      title.textContent = reply ? 'Reply to ' + opener.dataset.replyName : title.dataset.default;
      if (sub) sub.textContent = reply ? 'Your reply goes to ' + opener.dataset.replyName + '.' : sub.dataset.default;
      if (send) send.textContent = reply ? 'Send reply' : send.dataset.default;
      if (quote) { quote.hidden = !reply; quote.textContent = reply ? opener.dataset.replyQuote : ''; }
      dialog.classList.toggle('is-reply', reply);
    }

    function open(dialog, opener) {
      lastOpener = opener || null;
      // Reply buttons choose the recipient for you and put the cursor in the message box.
      var replyTo = opener && opener.dataset.replyTo;
      var select = replyTo && dialog.querySelector('select[name="recipient"]');
      if (select) {
        select.value = replyTo;
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
      setReplyMode(dialog, replyTo ? opener : null);
      if (!dialog.open) dialog.showModal();
      document.documentElement.classList.add('dialog-open');   // lock the page behind the pop-up
      var first = replyTo ? dialog.querySelector('textarea')
        : dialog.querySelector('.select-trigger, input:not([type="hidden"]), textarea');
      if (first) first.focus();
    }

    Array.prototype.forEach.call(document.querySelectorAll('[data-dialog-open]'), function (opener) {
      var dialog = document.getElementById(opener.dataset.dialogOpen);
      if (!dialog || typeof dialog.showModal !== 'function') return;   // old browsers keep the #link fallback
      setup(dialog);
      opener.addEventListener('click', function (e) { e.preventDefault(); open(dialog, opener); });
    });
    var hashed = window.location.hash && document.getElementById(window.location.hash.slice(1));
    if (hashed && hashed.tagName === 'DIALOG' && typeof hashed.showModal === 'function') {
      setup(hashed);
      history.replaceState(null, '', window.location.pathname + window.location.search);
      open(hashed, null);
    }
  }

  function enhanceCharCounters() {
    Array.prototype.forEach.call(document.querySelectorAll('[data-count-for]'), function (counter) {
      var field = document.getElementById(counter.dataset.countFor);
      if (!field || !field.maxLength || field.maxLength < 0) return;
      function update() {
        counter.textContent = field.value.length.toLocaleString() + ' / ' + field.maxLength.toLocaleString();
        counter.classList.toggle('is-near', field.value.length > field.maxLength * 0.9);
      }
      field.addEventListener('input', update);
      update();
    });
  }

  /* ── Long lists: show 10, "Show more" adds 10, "Show less" goes back ── */
  /* Without JavaScript every item stays visible. */

  function enhanceShowMore(list) {
    var step = Number(list.dataset.showMore) || 10;
    var items = Array.prototype.filter.call(list.children, function (el) { return !el.classList.contains('empty-state'); });
    if (items.length <= step) return;
    var shown = step;
    var bar = document.createElement('div');
    bar.className = 'show-more-bar';
    var more = document.createElement('button');
    more.type = 'button';
    more.className = 'button secondary';
    var less = document.createElement('button');
    less.type = 'button';
    less.className = 'button secondary';
    less.textContent = 'Show less';
    var status = document.createElement('p');
    status.className = 'sr-only';
    status.setAttribute('aria-live', 'polite');
    bar.appendChild(more); bar.appendChild(less); bar.appendChild(status);
    list.insertAdjacentElement('afterend', bar);

    function render() {
      items.forEach(function (item, i) { item.hidden = i >= shown; });
      var left = items.length - shown;
      more.hidden = left <= 0;
      more.textContent = 'Show more (' + Math.min(step, left) + ' of ' + left + ' left)';
      less.hidden = shown <= step;
      status.textContent = 'Showing ' + Math.min(shown, items.length) + ' of ' + items.length + '.';
    }
    more.addEventListener('click', function () {
      var firstNew = items[shown];
      shown += step;
      render();
      if (firstNew) { firstNew.setAttribute('tabindex', '-1'); firstNew.focus({ preventScroll: true }); }
    });
    less.addEventListener('click', function () {
      shown = step;
      render();
      list.scrollIntoView({ block: 'start', behavior: 'smooth' });
      more.focus({ preventScroll: true });
    });
    render();
  }

  /* ── Forms that only make sense when something changed ─────── */

  // Messages created in the browser go where server messages appear: the top of the page.
  var INFO_ICON = '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7v1"/></svg>';

  function showPageNotice(text, form) {
    // Inside an open pop-up the message goes in the pop-up (the page behind is dimmed); otherwise at the top of the page.
    var dialog = form && form.closest('dialog[open]');
    var main = document.getElementById('main');
    var host = dialog ? dialog.querySelector('.dialog-body') || dialog.querySelector('.dialog-actions') : main;
    if (!host) return;
    var existing = document.querySelector('.notice[data-client]');
    if (existing) existing.remove();
    var notice = document.createElement('div');
    notice.className = 'notice info';
    notice.setAttribute('role', 'status');
    notice.dataset.client = '';
    notice.innerHTML = INFO_ICON + '<span></span>';
    notice.lastChild.textContent = text;
    if (dialog) {   // top of the pop-up, right under its title
      notice.classList.add('dialog-notice');
      if (host.classList.contains('dialog-body')) host.insertBefore(notice, host.firstChild);
      else host.parentNode.insertBefore(notice, host);
    }
    else { main.insertBefore(notice, main.firstChild); }
    notice.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    autoHide(notice);
  }

  function enhanceChangeDetection(form) {
    function changed() {
      var tracked = Array.prototype.some.call(form.querySelectorAll('[data-track]'), function (f) {
        return f.value.trim() !== f.defaultValue.trim();
      });
      var filled = Array.prototype.some.call(form.querySelectorAll('[data-track-filled]'), function (f) { return f.value !== ''; });
      return tracked || filled;
    }
    // Steps such as "Confirm it's you" only appear once something has changed.
    var reveal = form.querySelectorAll('[data-show-when-changed]');
    function syncReveal() {
      var on = changed();
      Array.prototype.forEach.call(reveal, function (section) {
        if (section.hidden === !on) return;
        section.hidden = !on;
        if (!on) Array.prototype.forEach.call(section.querySelectorAll('input'), function (f) { f.value = ''; clearError(f); });
      });
    }
    form.addEventListener('input', syncReveal);
    form.addEventListener('change', syncReveal);
    syncReveal();
    // Capture phase: runs before validation, so an untouched form is not told to fill anything in.
    form.addEventListener('submit', function (e) {
      if (changed()) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      showPageNotice('No changes to save.', form);
    }, true);
  }

  /* ── Date picker (replaces the browser's calendar popup) ────── */
  /* The original <input type="date"> stays in the form (hidden) and keeps the YYYY-MM-DD value. */

  var MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  var CAL_ICON = '<svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true" focusable="false" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/></svg>';
  var datePickerCount = 0;

  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function isoDate(d) { return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()); }
  function parseIso(v) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v || '');
    return m ? new Date(+m[1], +m[2] - 1, +m[3]) : null;   // local date, no time-zone shift
  }

  function enhanceDatePicker(input) {
    datePickerCount += 1;
    var id = (input.id || 'date-' + datePickerCount) + '-picker';
    var wrap = document.createElement('div');
    wrap.className = 'date-picker';
    var trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.id = id;
    trigger.className = 'date-trigger';
    trigger.setAttribute('aria-haspopup', 'dialog');
    trigger.setAttribute('aria-expanded', 'false');
    trigger.innerHTML = '<span class="date-value"></span>' + CAL_ICON;
    var panel = document.createElement('div');
    panel.className = 'date-panel';
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-label', 'Choose a date');
    panel.hidden = true;
    wrap.appendChild(trigger);
    wrap.appendChild(panel);
    input.insertAdjacentElement('afterend', wrap);
    input.hidden = true;
    input.tabIndex = -1;
    var label = input.id && document.querySelector('label[for="' + input.id + '"]');
    if (label) {
      if (!label.id) label.id = id + '-label';
      label.htmlFor = id;
      trigger.setAttribute('aria-labelledby', label.id + ' ' + id);
    }

    var view = 'days';
    var cursor = new Date();
    var minIso = input.dataset.min || '';
    function allowed(iso) { return !minIso || iso >= minIso || iso === input.defaultValue; }

    function renderTrigger() {
      var d = parseIso(input.value);
      trigger.querySelector('.date-value').textContent = d
        ? d.toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'long', year: 'numeric' })
        : 'Select a date';
      trigger.classList.toggle('is-placeholder', !d);
    }

    function cell(action, value, text, classes, labelText, current, disabled) {
      return '<button type="button" class="date-cell ' + classes + (disabled ? ' is-disabled' : '') + '" data-action="' + action + '" data-value="' + value + '"' +
        (disabled ? ' aria-disabled="true"' : '') +
        (labelText ? ' aria-label="' + labelText + '"' : '') + (current ? ' aria-pressed="true"' : '') +
        ' tabindex="' + (classes.indexOf('is-cursor') !== -1 ? '0' : '-1') + '">' + text + '</button>';
    }

    function render() {
      var selected = parseIso(input.value);
      var today = new Date();
      var y = cursor.getFullYear(), m = cursor.getMonth();
      var title, body = '';
      if (view === 'days') {
        title = MONTHS[m] + ' ' + y;
        body += '<div class="date-weekdays" aria-hidden="true"><span>Su</span><span>Mo</span><span>Tu</span><span>We</span><span>Th</span><span>Fr</span><span>Sa</span></div><div class="date-grid days">';
        var start = new Date(y, m, 1 - new Date(y, m, 1).getDay());
        for (var i = 0; i < 42; i++) {
          var d = new Date(start.getFullYear(), start.getMonth(), start.getDate() + i);
          var cls = (d.getMonth() !== m ? 'is-other ' : '') + (isoDate(d) === isoDate(today) ? 'is-today ' : '') +
            (selected && isoDate(d) === isoDate(selected) ? 'is-selected ' : '') + (isoDate(d) === isoDate(cursor) ? 'is-cursor' : '');
          body += cell('day', isoDate(d), d.getDate(), cls,
            d.toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }),
            selected && isoDate(d) === isoDate(selected), !allowed(isoDate(d)));
        }
        body += '</div>';
      } else if (view === 'months') {
        title = String(y);
        body += '<div class="date-grid months">';
        for (var mi = 0; mi < 12; mi++) {
          var mcls = (mi === m ? 'is-cursor ' : '') + (selected && selected.getFullYear() === y && selected.getMonth() === mi ? 'is-selected' : '');
          body += cell('month', mi, MONTHS[mi].slice(0, 3), mcls, MONTHS[mi] + ' ' + y, false,
            !!minIso && isoDate(new Date(y, mi + 1, 0)) < minIso);   // whole month is in the past
        }
        body += '</div>';
      } else {
        var first = Math.floor(y / 12) * 12;
        title = first + ' – ' + (first + 11);
        body += '<div class="date-grid years">';
        for (var yi = first; yi < first + 12; yi++) {
          var ycls = (yi === y ? 'is-cursor ' : '') + (selected && selected.getFullYear() === yi ? 'is-selected' : '');
          body += cell('year', yi, yi, ycls, String(yi), false, !!minIso && (yi + '-12-31') < minIso);
        }
        body += '</div>';
      }
      var unit = view === 'days' ? 'month' : (view === 'months' ? 'year' : '12 years');
      panel.innerHTML =
        '<div class="date-head">' +
          '<button type="button" class="date-title" data-action="zoom" aria-label="' + (view === 'years' ? 'Years ' : 'Choose month or year, currently ') + title + '">' + title +
            (view === 'years' ? '' : ' <span class="date-caret" aria-hidden="true">▾</span>') + '</button>' +
          '<span class="date-nav"><button type="button" data-action="prev" aria-label="Previous ' + unit + '">‹</button>' +
          '<button type="button" data-action="next" aria-label="Next ' + unit + '">›</button></span>' +
        '</div>' + body +
        '<div class="date-foot"><button type="button" data-action="clear">Clear</button><button type="button" data-action="today">Today</button></div>';
    }

    function place() {
      if (panel.hidden) return;
      var r = trigger.getBoundingClientRect();
      var h = panel.offsetHeight, w = panel.offsetWidth, gap = 6, edge = 8;
      var top = r.bottom + gap;
      if (top + h > window.innerHeight - edge) {
        top = r.top - gap - h >= edge ? r.top - gap - h : Math.max(edge, window.innerHeight - h - edge);   // flip above, or fit
      }
      panel.style.top = top + 'px';
      panel.style.left = Math.min(r.left, window.innerWidth - w - edge) + 'px';
    }
    window.addEventListener('resize', place);
    document.addEventListener('scroll', place, true);   // also when a pop-up scrolls

    function focusCursor() {
      var target = panel.querySelector('.is-cursor') || panel.querySelector('.date-cell');
      if (target) target.focus();
    }

    function shift(days, months) {
      var day = cursor.getDate();
      if (months) {
        var t = new Date(cursor.getFullYear(), cursor.getMonth() + months, 1);
        var last = new Date(t.getFullYear(), t.getMonth() + 1, 0).getDate();
        cursor = new Date(t.getFullYear(), t.getMonth(), Math.min(day, last));
      } else {
        cursor = new Date(cursor.getFullYear(), cursor.getMonth(), day + days);
      }
    }

    function choose(value) {
      input.value = value;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
      renderTrigger();
      close(true);
    }

    function open() {
      cursor = parseIso(input.value) || new Date();
      if (!allowed(isoDate(cursor))) cursor = parseIso(minIso) || new Date();
      view = 'days';
      render();
      panel.hidden = false;
      wrap.classList.add('is-open');
      trigger.setAttribute('aria-expanded', 'true');
      // Open upwards when there is not enough room below.
      place();
      focusCursor();
    }

    function close(returnFocus) {
      if (panel.hidden) return;
      panel.hidden = true;
      wrap.classList.remove('is-open');
      trigger.setAttribute('aria-expanded', 'false');
      if (returnFocus) trigger.focus();
    }

    trigger.addEventListener('click', function () { if (panel.hidden) open(); else close(true); });
    panel.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b || b.getAttribute('aria-disabled') === 'true') return;
      var action = b.dataset.action;
      if (action === 'day') return choose(b.dataset.value);
      if (action === 'clear') { input.value = ''; input.dispatchEvent(new Event('input', { bubbles: true })); input.dispatchEvent(new Event('change', { bubbles: true })); renderTrigger(); return close(true); }
      if (action === 'today') return choose(isoDate(new Date()));
      if (action === 'zoom') view = view === 'days' ? 'months' : 'years';
      if (action === 'month') { cursor = new Date(cursor.getFullYear(), +b.dataset.value, Math.min(cursor.getDate(), 28)); view = 'days'; }
      if (action === 'year') { cursor = new Date(+b.dataset.value, cursor.getMonth(), Math.min(cursor.getDate(), 28)); view = 'months'; }
      if (action === 'prev' || action === 'next') {
        var dir = action === 'prev' ? -1 : 1;
        if (view === 'days') shift(0, dir);
        else cursor = new Date(cursor.getFullYear() + dir * (view === 'months' ? 1 : 12), cursor.getMonth(), 1);
      }
      render();
      place();
      var again = panel.querySelector('[data-action="' + action + '"]');
      (again && (action === 'prev' || action === 'next' || action === 'zoom') ? again : panel.querySelector('.is-cursor') || panel).focus();
    });
    panel.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); return close(true); }
      if (view !== 'days' || !e.target.classList.contains('date-cell')) return;
      var moves = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [-7, 0], ArrowDown: [7, 0], PageUp: [0, -1], PageDown: [0, 1] };
      if (moves[e.key]) { e.preventDefault(); shift(moves[e.key][0], moves[e.key][1]); render(); focusCursor(); }
      else if (e.key === 'Home') { e.preventDefault(); shift(-cursor.getDay(), 0); render(); focusCursor(); }
      else if (e.key === 'End') { e.preventDefault(); shift(6 - cursor.getDay(), 0); render(); focusCursor(); }
    });
    document.addEventListener('pointerdown', function (e) { if (!wrap.contains(e.target)) close(false); });
    renderTrigger();
  }

  /* ── Table search and filter: update as you type or tick ───── */

  function enhanceAutoFilter(form) {
    var search = form.querySelector('input[type="search"]');
    var menu = form.querySelector('.filter-menu');
    var timer = null;
    function go(refocus) {
      try { if (refocus) sessionStorage.setItem('refocus-search', search.id); } catch (e) { /* storage blocked */ }
      form.submit();
    }
    if (search) {
      search.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () { go(true); }, 500);
      });
      // After the page reloads from typing, put the cursor back at the end of the search box.
      try {
        if (sessionStorage.getItem('refocus-search') === search.id) {
          sessionStorage.removeItem('refocus-search');
          search.focus();
          var end = search.value.length;
          search.setSelectionRange(end, end);
        }
      } catch (e) { /* storage blocked */ }
    }
    Array.prototype.forEach.call(form.querySelectorAll('.filter-option input'), function (box) {
      box.addEventListener('change', function () { go(false); });
    });
    if (menu) {
      document.addEventListener('pointerdown', function (e) { if (menu.open && !menu.contains(e.target)) menu.open = false; });
      menu.addEventListener('keydown', function (e) { if (e.key === 'Escape') { menu.open = false; menu.querySelector('summary').focus(); } });
    }
  }

  /* ── Loading state for slow submits (uploads are scanned before saving) ── */

  function enhanceLoading(form) {
    var button = form.querySelector('button[type="submit"]');
    if (!button) return;
    var original = button.innerHTML;
    form.addEventListener('submit', function (e) {
      if (e.defaultPrevented) return;   // validation or "no changes" stopped it
      button.disabled = true;
      button.classList.add('is-loading');
      button.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>' + (form.dataset.loading || 'Saving…') + '</span>';
      form.setAttribute('aria-busy', 'true');
      Array.prototype.forEach.call(form.querySelectorAll('[data-dialog-close]'), function (b) { b.disabled = true; });
    });
    // Coming back with the browser's Back button: restore the button.
    window.addEventListener('pageshow', function () {
      button.disabled = false;
      button.classList.remove('is-loading');
      button.innerHTML = original;
      form.removeAttribute('aria-busy');
      Array.prototype.forEach.call(form.querySelectorAll('[data-dialog-close]'), function (b) { b.disabled = false; });
    });
  }

  /* ── Copy buttons ([data-copy] → element id whose text is copied) ── */

  function enhanceCopy(button) {
    var source = document.getElementById(button.dataset.copy);
    if (!source) return;
    button.hidden = false;   // only shown when JavaScript can copy
    var label = button.textContent;
    button.addEventListener('click', function () {
      var items = source.querySelectorAll('code');
      var text = items.length > 1
        ? Array.prototype.map.call(items, function (c) { return c.textContent.trim(); }).join('\n')
        : source.textContent.trim();
      function done(ok) {
        button.textContent = ok ? 'Copied' : 'Press Ctrl+C';
        button.classList.toggle('is-copied', ok);
        setTimeout(function () { button.textContent = label; button.classList.remove('is-copied'); }, 2000);
      }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
      } else {
        // Plain-HTTP fallback: select the text so it can be copied.
        var range = document.createRange();
        range.selectNodeContents(source);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        var ok = false;
        try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
        done(ok);
      }
    });
  }

  /* ── Six-digit code boxes: pasting "672 542", " 672542 " or text around the code still works ── */

  function enhanceDigitCode(input) {
    var size = 6;
    input.addEventListener('paste', function (event) {
      var text = (event.clipboardData || window.clipboardData).getData('text') || '';
      var digits = text.replace(/\D/g, '');
      if (digits.length < size) return;
      event.preventDefault();
      input.value = digits.slice(0, size);
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
    input.addEventListener('input', function () {
      var clean = input.value.replace(/\D/g, '').slice(0, size);
      if (clean !== input.value) input.value = clean;
    });
  }

  /* ── Download recovery codes as a text file (made in the browser; never sent anywhere) ── */

  function enhanceCodeDownload(button) {
    var source = document.getElementById(button.dataset.downloadCodes);
    if (!source || !window.Blob || !window.URL) return;
    var tools = button.closest('.recovery-tools');
    if (tools) tools.hidden = false;
    button.addEventListener('click', function () {
      var codes = Array.prototype.map.call(source.querySelectorAll('code'), function (c) { return c.textContent.trim(); });
      var text = 'Campus recovery codes\r\nSaved ' + new Date().toLocaleString('en-GB') + '\r\n\r\n' +
        codes.join('\r\n') + '\r\n\r\nEach code works once. Keep this file private.\r\n';
      var url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      var link = document.createElement('a');
      link.href = url;
      link.download = 'campus-recovery-codes.txt';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    });
  }

  /* ── Sidebar menu button (small screens) ────────────────────── */

  function enhanceSidebarCollapse() {
    // The logo icon toggles the sidebar.
    var buttons = document.querySelectorAll('.brand-toggle');
    if (!buttons.length) return;
    var root = document.documentElement;
    var phone = window.matchMedia('(max-width: 900px)');
    function render() {
      var collapsed = root.classList.contains('sidebar-collapsed');
      var label = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
      Array.prototype.forEach.call(buttons, function (b) {
        b.setAttribute('aria-label', phone.matches && b.classList.contains('brand-toggle') ? 'Open menu' : label);
        b.title = label;
      });
    }
    Array.prototype.forEach.call(buttons, function (b) {
      b.addEventListener('click', function () {
        if (phone.matches) {   // on phones the logo opens the menu instead
          var toggle = document.querySelector('.sidebar-toggle');
          if (toggle) toggle.click();
          return;
        }
        var collapsed = root.classList.toggle('sidebar-collapsed');
        // A cookie (not localStorage) lets the server render the next page already collapsed, with no flicker.
        document.cookie = 'sidebar=' + (collapsed ? 'collapsed' : 'open') + '; path=/; max-age=31536000; SameSite=Lax';
        render();
      });
    });
    render();
  }

  function enhanceUserMenu() {
    var menu = document.querySelector('.user-menu');
    if (!menu) return;
    document.addEventListener('pointerdown', function (e) { if (menu.open && !menu.contains(e.target)) menu.open = false; });
    menu.addEventListener('keydown', function (e) { if (e.key === 'Escape' && menu.open) { menu.open = false; menu.querySelector('summary').focus(); } });
  }

  function enhanceSidebar() {
    enhanceSidebarCollapse();
    enhanceUserMenu();
    var sidebar = document.querySelector('.sidebar');
    var button = sidebar && sidebar.querySelector('.sidebar-toggle');
    if (!button) return;
    function setOpen(open) {
      sidebar.classList.toggle('is-open', open);
      button.setAttribute('aria-expanded', open ? 'true' : 'false');
      button.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    }
    button.addEventListener('click', function () { setOpen(!sidebar.classList.contains('is-open')); });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && sidebar.classList.contains('is-open')) { setOpen(false); button.focus(); }
    });
  }

  /* ── Required markers ───────────────────────────────────────── */

  function markRequired() {
    Array.prototype.forEach.call(document.querySelectorAll('[required], [data-required-when-shown]'), function (field) {
      var label = field.id && document.querySelector('label[for="' + field.id + '"]');
      if (!label || label.querySelector('.required-mark')) return;
      var optional = label.querySelector('.field-optional');
      var mark = document.createElement('span');
      mark.className = 'required-mark';
      mark.setAttribute('aria-hidden', 'true');   // the field itself already says "required"
      mark.textContent = '*';
      label.insertBefore(mark, optional);
    });
  }

  /* ── Multi-step form (Back / Next) ──────────────────────────── */
  /* All steps stay in one form and are submitted together; without JavaScript
     every step is shown on one page. */

  function enhanceSteps(form) {
    var steps = Array.prototype.slice.call(form.querySelectorAll('[data-step]'));
    if (steps.length < 2) return;
    var stepper = form.querySelector('.stepper');
    var status = form.querySelector('[data-step-status]');
    var back = form.querySelector('[data-step-back]');
    var next = form.querySelector('[data-step-next]');
    var submit = form.querySelector('.step-submit');
    var current = 0;
    var furthest = 0;

    function stepFields(step) {
      return Array.prototype.filter.call(step.querySelectorAll('input, select, textarea'), function (el) {
        return el.willValidate && el.type !== 'hidden';
      });
    }

    function show(index, moveFocus) {
      current = index;
      furthest = Math.max(furthest, index);
      steps.forEach(function (step, i) { step.hidden = i !== index; });
      var last = index === steps.length - 1;
      back.hidden = index === 0;
      next.hidden = last;
      submit.hidden = !last;
      form.dataset.step = index + 1;
      if (stepper) {
        Array.prototype.forEach.call(stepper.querySelectorAll('[data-step-marker]'), function (li, i) {
          li.classList.toggle('is-current', i === index);
          li.classList.toggle('is-done', i < index);
          var go = li.querySelector('button');
          go.disabled = i > furthest || i === index;
          if (i === index) li.setAttribute('aria-current', 'step'); else li.removeAttribute('aria-current');
        });
      }
      if (status) status.textContent = 'Step ' + (index + 1) + ' of ' + steps.length + ': ' +
        steps[index].querySelector('legend').lastChild.textContent;
      if (moveFocus) {
        var first = stepFields(steps[index])[0] || steps[index].querySelector('.select-trigger');
        var trigger = first && first.hidden ? first.nextElementSibling.querySelector('button') : first;
        if (trigger) trigger.focus({ preventScroll: true });
        form.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    }

    function goNext() {
      var invalid = stepFields(steps[current]).filter(function (f) { return !validateField(f); });
      if (invalid.length) {
        var f = invalid[0];
        (f.hidden ? f.nextElementSibling.querySelector('button') : f).focus();
        return;
      }
      show(current + 1, true);
    }

    next.addEventListener('click', goNext);
    back.addEventListener('click', function () { show(current - 1, true); });
    if (stepper) {
      stepper.hidden = false;
      stepper.addEventListener('click', function (e) {
        var go = e.target.closest('[data-step-go]');
        if (go && !go.disabled) show(Number(go.dataset.stepGo) - 1, true);
      });
    }

    // Enter in a field moves to the next step instead of submitting early.
    form.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && e.target.tagName === 'INPUT' && current < steps.length - 1) {
        e.preventDefault();
        goNext();
      }
    });

    // A failed final submit jumps back to the step holding the first problem.
    form.addEventListener('form:reveal', function (e) {
      var step = e.target.closest('[data-step]');
      var index = steps.indexOf(step);
      if (index !== -1 && index !== current) show(index, false);
    });

    form.classList.add('is-stepped');
    show(0, false);
  }

  function init() {
    enhanceSidebar();
    markRequired();   // before the menu re-points its label at the menu button
    Array.prototype.forEach.call(document.querySelectorAll('.captcha-refresh[data-refresh-url]'), enhanceCaptcha);
    Array.prototype.forEach.call(document.querySelectorAll('input[type="password"]'), enhancePasswordToggle);
    Array.prototype.forEach.call(document.querySelectorAll('[data-password-meter]'), enhancePasswordMeter);
    Array.prototype.forEach.call(document.querySelectorAll('input[type="date"]'), enhanceDatePicker);
    Array.prototype.forEach.call(document.querySelectorAll('form[data-steps]'), enhanceSteps);
    Array.prototype.forEach.call(document.querySelectorAll('select[data-enhance="menu"]'), enhanceSelect);
    Array.prototype.forEach.call(document.querySelectorAll('select[data-role-select]'), enhanceRoleFields);
    Array.prototype.forEach.call(document.querySelectorAll('form'), enhanceValidation);
    enhanceDialogs();
    Array.prototype.forEach.call(document.querySelectorAll('form[data-auto-filter]'), enhanceAutoFilter);
    Array.prototype.forEach.call(document.querySelectorAll('form[data-detect-changes]'), enhanceChangeDetection);
    Array.prototype.forEach.call(document.querySelectorAll('[data-show-more]'), enhanceShowMore);
    enhanceCharCounters();
    Array.prototype.forEach.call(document.querySelectorAll('.notice.error'), function (n) { autoHide(n); });
    Array.prototype.forEach.call(document.querySelectorAll('form[data-loading]'), enhanceLoading);
    Array.prototype.forEach.call(document.querySelectorAll('[data-copy]'), enhanceCopy);
    Array.prototype.forEach.call(document.querySelectorAll('[data-download-codes]'), enhanceCodeDownload);
    Array.prototype.forEach.call(document.querySelectorAll('input[pattern="[0-9]{6}"]'), enhanceDigitCode);
    document.documentElement.classList.add('js');
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
