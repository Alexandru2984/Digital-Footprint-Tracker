// Asks for a password reset link and, when opened from one, sets the password.
(() => {
    'use strict';
    const $ = id => document.getElementById(id);
    const forgotForm = $('forgot-form');
    const resetForm = $('reset-form');
    // The token arrives in the fragment, which is never sent to a server. Take
    // it out of the address bar and history before anything else.
    const fragment = location.hash;
    const token = /^#token=([0-9a-f]{64})$/.exec(fragment)?.[1];
    if (fragment) history.replaceState(null, '', location.pathname);

    function show(form) {
        for (const other of [forgotForm, resetForm]) {
            other.classList.toggle('hidden', other !== form);
            other.classList.toggle('flex', other === form);
        }
    }

    function error(message) {
        $('error-msg').textContent = message;
        $('error-msg').classList.toggle('hidden', !message);
    }

    function done(message) {
        show(null);
        error('');
        $('reset-done').textContent = message;
        $('reset-done').classList.remove('hidden');
    }

    async function send(form, path, body) {
        const button = form.querySelector('button[type="submit"]');
        button.disabled = true;
        error('');
        try {
            const response = await fetch(path, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                credentials: 'include', body: JSON.stringify(body),
            });
            if (response.ok) return true;
            const data = await response.json().catch(() => ({}));
            error(response.status === 429 ? 'Too many attempts. Wait a few minutes and try again.' : data.reason || 'That did not work. Try again.');
        } catch {
            error('Network error. Check your connection and try again.');
        } finally {
            button.disabled = false;
        }
        return false;
    }

    forgotForm.addEventListener('submit', async event => {
        event.preventDefault();
        if (await send(forgotForm, '/api/auth/password/forgot', { email: $('email').value.trim() })) {
            done('If an account uses that address, a link is on its way. It works for one hour. Check the spam folder too.');
        }
    });

    resetForm.addEventListener('submit', async event => {
        event.preventDefault();
        const newPassword = $('new-password').value;
        if (newPassword !== $('confirm-password').value) {
            error('The two passwords are not the same.');
            $('confirm-password').focus();
            return;
        }
        if (await send(resetForm, '/api/auth/password/reset', { token, newPassword })) {
            done('Your password has been changed. You can sign in with it now.');
        }
    });

    show(token ? resetForm : forgotForm);
    if (fragment.startsWith('#token') && !token) error('That link is incomplete. Copy all of it from the email, or ask for a new one.');
})();
