<?php
/*
 * Sites que respondem publicamente se um email já está registado (técnica do Holehe).
 * Só entram verificações de disponibilidade: nenhuma cria conta, tenta entrar, pede recuperação ou envia mensagens.
 * Ficam de fora a recuperação de palavra-passe e os sites de encontros, saúde, adultos, armas e cibercrime.
 *
 * u endereço · form/json corpo (sem corpo = GET) · pre página de registo de onde se lê o código do formulário (tok)
 * th cabeçalho que leva esse código · sim/nao expressões aplicadas a "ESTADO\nCORPO"; sem correspondência = inconclusivo
 */
$mybb = static fn (string $name, string $base, string $home = '/index.php') => ['n' => $name, 'c' => 'Fóruns', 'u' => "$base/xmlhttp.php?action=email_availability", 'pre' => $base . $home, 'tok' => 'my_post_key = "([^"]+)"',
    'form' => ['email' => '{email}', 'my_post_key' => '{token}'], 'sim' => 'already in use by another member', 'nao' => '^200\n\s*(?:"?true|\{?"?success)'];
$csrf = '<meta[^>]+name="csrf-token"[^>]+content="([^"]+)"';

return [
    ['n' => 'X (Twitter)', 'c' => 'Redes sociais', 'u' => 'https://api.twitter.com/i/users/email_available.json?email={email}', 'sim' => '"taken":\s*true', 'nao' => '"taken":\s*false'],
    ['n' => 'Plurk', 'c' => 'Redes sociais', 'u' => 'https://www.plurk.com/Users/isEmailFound', 'form' => ['email' => '{email}'], 'sim' => '^200\nTrue', 'nao' => '^200\nFalse'],
    ['n' => 'Freelancer', 'c' => 'Trabalho', 'u' => 'https://www.freelancer.com/api/users/0.1/users/check?compact=true&new_errors=true', 'json' => ['user' => ['email' => '{email}']], 'sim' => 'EMAIL_ALREADY_IN_USE', 'nao' => '^200\n'],
    ['n' => 'Coroflot', 'c' => 'Trabalho', 'u' => 'https://www.coroflot.com/home/signup_email_check', 'form' => ['email' => '{email}'], 'sim' => '"data":\s*"?-2', 'nao' => '"data":\s*"?\d'],
    ['n' => 'Replit', 'c' => 'Programação', 'u' => 'https://replit.com/data/user/exists', 'json' => ['email' => '{email}'], 'h' => ['X-Requested-With' => 'XMLHttpRequest'], 'sim' => '"exists":\s*true', 'nao' => '"exists":\s*false'],
    ['n' => 'Codecademy', 'c' => 'Programação', 'u' => 'https://www.codecademy.com/register/validate', 'pre' => 'https://www.codecademy.com/register?redirect=%2F', 'tok' => $csrf, 'th' => 'X-CSRF-Token', 'json' => ['user' => ['email' => '{email}']], 'sim' => 'already (?:been )?taken', 'nao' => '^200\n'],
    ['n' => 'Treehouse', 'c' => 'Programação', 'u' => 'https://teamtreehouse.com/account/email_address', 'pre' => 'https://teamtreehouse.com/subscribe/new?trial=yes', 'tok' => $csrf, 'th' => 'X-CSRF-Token', 'form' => ['email' => '{email}'], 'sim' => 'email address is taken', 'nao' => '"success":\s*true|"organization_email"'],
    ['n' => 'WordPress.com', 'c' => 'Blogues e sites', 'u' => 'https://public-api.wordpress.com/rest/v1.1/users/{email}/auth-options?http_envelope=1', 'sim' => '"email_verified":\s*true', 'nao' => 'unknown_user|"email_verified":\s*false'],
    ['n' => 'Any.do', 'c' => 'Produtividade', 'u' => 'https://sm-prod2.any.do/check_email', 'json' => ['email' => '{email}'], 'sim' => '"user_exists":\s*true', 'nao' => '"user_exists":\s*false'],
    ['n' => 'Flickr', 'c' => 'Fotografia', 'u' => 'https://identity-api.flickr.com/migration?email={email}', 'sim' => '"state_code":\s*"5"', 'nao' => '"state_code":\s*"[^5]|User not found'],
    $mybb('Kodi', 'https://forum.kodi.tv'), $mybb('NextPVR', 'https://forums.nextpvr.com'), $mybb('BIOS Mods', 'https://bios-mods.com/forum'), $mybb('Online Sequencer', 'https://onlinesequencer.net/forum'),
    $mybb('Clash Farmer', 'https://www.clashfarmer.com/forum', '/'), $mybb('The Cardboard', 'https://thecardboard.org/board'),
];
