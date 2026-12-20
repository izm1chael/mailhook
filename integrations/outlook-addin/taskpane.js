// MailHook Outlook add-in taskpane.
//
// Plain browser JavaScript, no build step. The API token and server URL are
// entered once and kept in Office roaming settings, so they follow the user
// across Outlook clients.
(function () {
  'use strict';

  var DEFAULT_SERVER = 'https://mailhook.example.com';
  var serverInput = document.getElementById('server');
  var tokenInput = document.getElementById('token');
  var noteInput = document.getElementById('note');
  var sendButton = document.getElementById('send');
  var statusBox = document.getElementById('status');

  function settings() {
    return Office.context.roamingSettings;
  }

  function getSetting(key, fallback) {
    var value = settings().get(key);
    return value === null || value === undefined || value === '' ? fallback : value;
  }

  function saveSettings() {
    settings().set('mailhookServer', serverInput.value.trim().replace(/\/+$/, ''));
    settings().set('mailhookToken', tokenInput.value.trim());
    return new Promise(function (resolve, reject) {
      settings().saveAsync(function (result) {
        if (result.status === Office.AsyncResultStatus.Succeeded) {
          resolve();
        } else {
          reject(new Error((result.error && result.error.message) || 'could not save settings'));
        }
      });
    });
  }

  function setStatus(text, kind) {
    statusBox.textContent = text;
    statusBox.className = kind || '';
  }

  function messageID() {
    var item = Office.context.mailbox.item;
    return item && item.internetMessageId ? item.internetMessageId : '';
  }

  function reporter() {
    var profile = Office.context.mailbox.userProfile || {};
    return { email: profile.emailAddress || '', name: profile.displayName || '' };
  }

  async function report() {
    var server = serverInput.value.trim().replace(/\/+$/, '');
    var token = tokenInput.value.trim();
    var messageID = selectedMessageID();
    if (!server) {
      setStatus('Enter your MailHook URL first.', 'err');
      return;
    }
    if (!token) {
      setStatus('Enter an API token first.', 'err');
      return;
    }
    if (!messageID) {
      setStatus('This message has no internet Message-ID.', 'err');
      return;
    }
    sendButton.disabled = true;
    setStatus('Sending…');
    try {
      await saveSettings();
      var who = reporter();
      var response = await fetch(server + '/api/report', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ' + token,
          'X-MailHook-Client': 'outlook-addin'
        },
        body: JSON.stringify({
          message_id: messageID,
          reporter: { email: who.email, name: who.name },
          note: noteInput.value.trim()
        })
      });
      var data = await response.json().catch(function () { return {}; });
      if (!response.ok) {
        throw new Error(data.error || ('HTTP ' + response.status));
      }
      var text = 'Reported. MailHook report #' + data.id + (data.duplicate ? ' (already reported)' : '') + '.';
      setStatus(text, 'ok');
      noteInput.value = '';
    } catch (err) {
      setStatus('Report failed: ' + (err && err.message ? err.message : err), 'err');
    } finally {
      sendButton.disabled = false;
    }
  }

  function selectedMessageID() {
    var id = messageID();
    if (!id) {
      return '';
    }
    id = id.trim();
    return id.charAt(0) === '<' ? id : '<' + id + '>';
  }

  function init() {
    serverInput.value = getSetting('mailhookServer', DEFAULT_SERVER);
    tokenInput.value = getSetting('mailhookToken', '');
    sendButton.addEventListener('click', report);
  }

  if (typeof Office !== 'undefined' && Office.onReady) {
    Office.onReady(function (info) {
      if (info.host === Office.HostType.Outlook) {
        init();
      }
    });
  } else {
    // Allows opening the page in a plain browser while developing.
    init();
  }
})();
