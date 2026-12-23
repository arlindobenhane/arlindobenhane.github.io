'use strict';
document.getElementById('show-password').addEventListener('change', e => { document.getElementById('password').type = e.target.checked ? 'text' : 'password'; });
