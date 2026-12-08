document.querySelectorAll('[data-toggle-password]').forEach((button) => {
    button.addEventListener('click', () => {
        const input = document.getElementById(button.dataset.togglePassword);
        if (!input) return;

        const showing = input.type === 'text';
        input.type = showing ? 'password' : 'text';
        button.querySelector('span').textContent = showing ? 'SHOW' : 'HIDE';
        button.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
        input.focus();
    });
});
