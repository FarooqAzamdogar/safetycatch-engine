// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Download rules: risky file types, disguised names, and software that is
// downloaded from somewhere other than its maker (malvertising, fake
// "AI video generator" sites, cracked software and game cheats).

import type { RuleDef } from './types.ts';

const d = (r: Omit<RuleDef, 'analyzer'>): RuleDef => ({ analyzer: 'download', ...r });

export const DOWNLOAD_RULES: readonly RuleDef[] = [
  d({ id: 'download.ext.script', severity: 'high', weight: 60, title: 'Script or shortcut file (.{ext})', detail: 'A .{ext} file runs commands as soon as it is opened. Regular documents and media never come as .{ext}.', tags: ['risky-type', 'executable'], advice: ['advice.download.dont-open'] }),
  d({ id: 'download.ext.executable', severity: 'medium', weight: 35, title: 'Program or installer (.{ext})', detail: 'A .{ext} file installs or runs software. Only open it if you meant to download this program from its maker.', tags: ['risky-type', 'executable'], advice: ['advice.download.official'] }),
  d({ id: 'download.ext.disk-image', severity: 'medium', weight: 35, title: 'Disk image (.{ext})', detail: 'A .{ext} disk image can hide programs inside and is often used to slip malware past security warnings.', tags: ['risky-type', 'container'] }),
  d({ id: 'download.ext.android-app', severity: 'high', weight: 60, title: 'Android app from outside the Play Store', detail: 'This is an Android app file (.{ext}). Installing apps from websites or chats is the main way banking trojans get onto phones.', tags: ['risky-type', 'executable'], advice: ['advice.qr.app'] }),
  d({ id: 'download.ext.ios-profile', severity: 'high', weight: 60, title: 'Device configuration profile', detail: 'A .{ext} profile can install a VPN, route your traffic or trust a new security certificate.', tags: ['risky-type'] }),
  d({ id: 'download.ext.macro-doc', severity: 'medium', weight: 35, title: 'Document that can contain macros (.{ext})', detail: 'This document type can run built-in programs (macros) when opened.', tags: ['risky-type'] }),
  d({ id: 'download.ext.archive', severity: 'low', weight: 10, title: 'Compressed archive (.{ext})', detail: 'Archives can contain anything; check what is inside before opening files from it.', tags: ['container'] }),
  d({ id: 'download.double-extension', severity: 'critical', weight: 85, title: 'Disguised file type', detail: '"{name}" pretends to be a .{fake} file, but it is really a .{ext} file that can run on your computer.', tags: ['deception'], advice: ['advice.download.dont-open'] }),
  d({ id: 'download.bidi-override', severity: 'critical', weight: 90, title: 'File name written backwards to hide its type', detail: 'The file name contains a hidden direction-changing character, so it is displayed differently from its real name. Its real type is .{ext}.', tags: ['deception'], advice: ['advice.download.dont-open'] }),
  d({ id: 'download.lookalike-extension', severity: 'high', weight: 65, title: 'Look-alike letters in the file type', detail: 'The file type ".{ext}" uses characters that only look like normal letters, to disguise what the file is.', tags: ['deception'] }),
  d({ id: 'download.brand-mismatch', severity: 'high', weight: 65, title: '{software} download from the wrong site', detail: 'This looks like the {software} installer, but it comes from {domainText}, not {software}\'s official site. Fake download sites buy ads to appear above the real one.', tags: ['impersonation'], advice: ['advice.download.official', 'advice.download.dont-open'] }),
  d({ id: 'download.ugc-host', severity: 'medium', weight: 35, title: 'File hosted on {platform}', detail: 'This file comes from {platform}, where anyone can upload files. Malware is often spread this way.', tags: ['ugc'] }),
  d({ id: 'download.ad-referrer', severity: 'medium', weight: 35, title: 'You got here from an ad', detail: 'The download started after an ad click. Criminals buy search ads that look like the real download page.', tags: ['malvertising'], advice: ['advice.download.ads'] }),
  d({ id: 'download.lure-name', severity: 'medium', weight: 35, title: 'Program disguised as a document', detail: 'A program file is named like an invoice, delivery note or other document ("{word}"). Real documents are not programs.', tags: ['deception'] }),
  d({ id: 'download.crack-keygen', severity: 'high', weight: 60, title: 'Cracked software, cheat or key generator', detail: 'File names like "{word}" are the most common way password-stealing malware spreads.', tags: ['lure'], advice: ['advice.download.dont-open'] }),
  d({ id: 'download.password-in-name', severity: 'medium', weight: 35, title: 'Password-protected archive', detail: 'The file name contains a password. Attackers lock archives with a password so security scanners cannot look inside.', tags: ['deception'] }),
  d({ id: 'download.insecure', severity: 'medium', weight: 30, title: 'Program downloaded without encryption', detail: 'This program is downloaded over plain http, so it could be swapped on the way.', tags: [] }),
  d({ id: 'download.smuggled', severity: 'high', weight: 60, title: 'File built inside the web page', detail: 'This file was assembled by the page itself ({scheme}: link) instead of downloaded from a server. This "HTML smuggling" trick sneaks files past email and web filters.', tags: ['deception'] }),
  d({ id: 'download.combo.ad-impersonation', severity: 'critical', weight: 85, title: 'Fake download from an ad', detail: 'You clicked an ad and are downloading a well-known program from a site that is not its maker. This is how malvertising campaigns spread info-stealers.', tags: ['combo'], when: [['malvertising'], ['impersonation']], advice: ['advice.download.dont-open', 'advice.download.ads'] }),
  d({ id: 'download.combo.disguised-from-platform', severity: 'critical', weight: 85, title: 'Disguised program on a file-sharing site', detail: 'A disguised program is being downloaded from a site where anyone can upload files.', tags: ['combo'], when: [['deception', 'lure'], ['ugc']], advice: ['advice.download.dont-open'] }),
];

/** Extension groups (lower case, no dot). */
export const EXTENSIONS = {
  script: ['bat', 'cmd', 'com', 'pif', 'scr', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'lnk', 'url', 'cpl', 'reg', 'scf', 'sct', 'chm', 'xll', 'msc', 'inf', 'application', 'appref-ms', 'appinstaller', 'library-ms', 'search-ms', 'searchconnector-ms', 'settingcontent-ms', 'gadget', 'msp', 'mst', 'command', 'tool', 'terminal', 'workflow', 'applescript', 'scpt', 'desktop'],
  executable: ['exe', 'msi', 'msix', 'msixbundle', 'appx', 'appxbundle', 'jar', 'dll', 'sys', 'dmg', 'pkg', 'mpkg', 'app', 'deb', 'rpm', 'run', 'appimage', 'sh', 'bin', 'elf', 'ipa', 'xpi', 'crx', 'vsix'],
  diskImage: ['iso', 'img', 'vhd', 'vhdx', 'udf'],
  android: ['apk', 'apks', 'xapk', 'apkm', 'aab'],
  iosProfile: ['mobileconfig'],
  macroDoc: ['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppsm', 'sldm', 'one', 'onepkg', 'iqy', 'slk'],
  archive: ['zip', 'rar', '7z', 'cab', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'zst', 'ace', 'arj', 'lzh', 'z'],
} as const;

/** Extensions of documents and media: a risky extension after one of these is a disguise. */
export const DECOY_EXTENSIONS: readonly string[] = [
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'odt', 'csv', 'jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'heic',
  'mp3', 'mp4', 'mov', 'avi', 'mkv', 'wav', 'wmv', 'html', 'htm', 'eml', 'msg', 'zip', 'rar', 'svg',
];

/** Words in file names that pretend to be business documents. */
export const LURE_NAME_RE: RegExp =
  /(?:invoice|factura|fattura|rechnung|facture|fatura|receipt|recibo|payment|pagamento|pago|remittance|statement|extrato|bank[_ -]?details|swift|purchase[_ -]?order|\bpo[_ -]?\d|quotation|cotizacion|orcamento|contract|agreement|salary|bonus|payroll|hr[_ -]?policy|resume|cv[_ -]|shipping|shipment|delivery|tracking|dhl|fedex|ups|usps|parcel|scan(?:ned)?[_ -]?(?:doc|document)|document|voicemail|fax|tax|refund)/i;

/** Words in file names typical of cracked software and cheats. */
export const CRACK_NAME_RE: RegExp =
  /(?:crack(?:ed)?|keygen|key[_ -]?generator|patch(?:er)?\b|activator|kms[_ -]?pico|loader|cheat|hack(?:ed)?|aimbot|wallhack|injector|mod[_ -]?menu|unlocker|serial|license[_ -]?key|full[_ -]?version|free[_ -]?download|premium[_ -]?unlocked|nulled|warez|torrent)/i;

/** Popular software and where it is officially distributed (registrable domains). */
export const SOFTWARE: ReadonlyArray<{ readonly name: string; readonly re: RegExp; readonly domains: readonly string[] }> = [
  { name: 'Google Chrome', re: /\b(?:google[_ -]?)?chrome(?:[_ -]?setup|[_ -]?installer|standalone)|\bchromesetup/i, domains: ['google.com', 'gstatic.com', 'googleapis.com', 'gvt1.com'] },
  { name: 'Zoom', re: /\bzoom(?:installer|[_ -]?setup|[_ -]?client|\.(?:exe|msi|pkg|dmg))/i, domains: ['zoom.us', 'zoom.com', 'zoomgov.com'] },
  { name: 'Microsoft Teams', re: /\bms[_ -]?teams|\bteams[_ -]?(?:setup|installer)|\bteamssetup/i, domains: ['microsoft.com', 'office.net', 'live.com', 'office.com'] },
  { name: 'AnyDesk', re: /\banydesk/i, domains: ['anydesk.com'] },
  { name: 'TeamViewer', re: /\bteamviewer/i, domains: ['teamviewer.com'] },
  { name: 'Notepad++', re: /\bnotepad(?:\+\+|plusplus|pp)\b|\bnpp\.\d/i, domains: ['notepad-plus-plus.org', 'github.com', 'githubusercontent.com'] },
  { name: '7-Zip', re: /\b7-?zip|\b7z\d{3,4}/i, domains: ['7-zip.org', 'github.com', 'githubusercontent.com', 'sourceforge.net'] },
  { name: 'VLC', re: /\bvlc[_ -]?(?:\d|media|player|setup)/i, domains: ['videolan.org'] },
  { name: 'WinRAR', re: /\bwinrar/i, domains: ['win-rar.com', 'rarlab.com'] },
  { name: 'OBS Studio', re: /\bobs[_ -]?studio/i, domains: ['obsproject.com', 'github.com', 'githubusercontent.com'] },
  { name: 'Discord', re: /\bdiscord[_ -]?setup|\bdiscordsetup/i, domains: ['discord.com', 'discordapp.net', 'discordapp.com'] },
  { name: 'Telegram Desktop', re: /\btelegram[_ -]?(?:desktop|setup)|\btsetup/i, domains: ['telegram.org', 'github.com', 'githubusercontent.com'] },
  { name: 'WhatsApp Desktop', re: /\bwhatsapp[_ -]?(?:setup|desktop|installer)/i, domains: ['whatsapp.com', 'whatsapp.net', 'microsoft.com'] },
  { name: 'Slack', re: /\bslack[_ -]?setup|\bslacksetup/i, domains: ['slack.com', 'slack-edge.com'] },
  { name: 'Firefox', re: /\bfirefox[_ -]?(?:setup|installer)/i, domains: ['mozilla.org', 'mozilla.net'] },
  { name: 'Brave', re: /\bbrave(?:browser)?[_ -]?setup/i, domains: ['brave.com'] },
  { name: 'Steam', re: /\bsteam[_ -]?setup|\bsteamsetup/i, domains: ['steampowered.com', 'steamstatic.com'] },
  { name: 'Python', re: /\bpython-\d\.\d/i, domains: ['python.org'] },
  { name: 'Node.js', re: /\bnode-v\d/i, domains: ['nodejs.org'] },
  { name: 'Git', re: /\bgit-\d[\d.]*-(?:64|32)-bit/i, domains: ['git-scm.com', 'github.com', 'githubusercontent.com'] },
  { name: 'Visual Studio Code', re: /\bvscode|\bvisual[_ -]?studio[_ -]?code|\bvscodeusersetup/i, domains: ['visualstudio.com', 'microsoft.com', 'vscode-cdn.net'] },
  { name: 'Cursor', re: /\bcursor[_ -]?(?:setup|installer|\d)/i, domains: ['cursor.com', 'cursor.sh', 'todesktop.com'] },
  { name: 'ChatGPT', re: /\bchatgpt[_ -]?(?:setup|installer|desktop|app)/i, domains: ['openai.com', 'chatgpt.com', 'oaistatic.com', 'microsoft.com'] },
  { name: 'Claude', re: /\bclaude[_ -]?(?:setup|installer|desktop)/i, domains: ['claude.ai', 'anthropic.com', 'claude.com'] },
  { name: 'Ollama', re: /\bollama[_ -]?setup|\bollamasetup/i, domains: ['ollama.com', 'github.com', 'githubusercontent.com'] },
  { name: 'LM Studio', re: /\blm[_ -]?studio/i, domains: ['lmstudio.ai'] },
  { name: 'Audacity', re: /\baudacity/i, domains: ['audacityteam.org', 'github.com', 'githubusercontent.com', 'muse-cdn.com'] },
  { name: 'GIMP', re: /\bgimp-\d/i, domains: ['gimp.org'] },
  { name: 'Blender', re: /\bblender-\d/i, domains: ['blender.org'] },
  { name: 'Malwarebytes', re: /\bmalwarebytes|\bmbsetup/i, domains: ['malwarebytes.com'] },
  { name: 'KeePass', re: /\bkeepass/i, domains: ['keepass.info', 'sourceforge.net'] },
  { name: 'Bitwarden', re: /\bbitwarden/i, domains: ['bitwarden.com', 'github.com', 'githubusercontent.com'] },
  { name: 'Signal Desktop', re: /\bsignal[_ -]?(?:desktop|setup)/i, domains: ['signal.org'] },
  { name: 'Ledger Live', re: /\bledger[_ -]?live/i, domains: ['ledger.com'] },
  { name: 'MetaMask', re: /\bmetamask/i, domains: ['metamask.io'] },
  { name: 'Exodus wallet', re: /\bexodus[_ -]?(?:wallet|setup|\d)/i, domains: ['exodus.com'] },
  { name: 'Trezor Suite', re: /\btrezor[_ -]?suite/i, domains: ['trezor.io'] },
  { name: 'PuTTY', re: /\bputty/i, domains: ['greenend.org.uk', 'earth.li'] },
  { name: 'WinSCP', re: /\bwinscp/i, domains: ['winscp.net'] },
  { name: 'FileZilla', re: /\bfilezilla/i, domains: ['filezilla-project.org'] },
  { name: 'Advanced IP Scanner', re: /\badvanced[_ -]?ip[_ -]?scanner/i, domains: ['advanced-ip-scanner.com'] },
  { name: 'Rufus', re: /\brufus-\d/i, domains: ['rufus.ie', 'github.com', 'githubusercontent.com'] },
  { name: 'CCleaner', re: /\bccleaner|\bccsetup/i, domains: ['ccleaner.com'] },
  { name: 'Spotify', re: /\bspotify[_ -]?setup|\bspotifysetup/i, domains: ['spotify.com', 'scdn.co', 'spotifycdn.com'] },
  { name: 'Roblox', re: /\broblox[_ -]?player|\brobloxplayer/i, domains: ['roblox.com', 'rbxcdn.com'] },
  { name: 'Epic Games Launcher', re: /\bepic[_ -]?games[_ -]?launcher|\bepicinstaller/i, domains: ['epicgames.com', 'unrealengine.com'] },
  { name: 'Minecraft', re: /\bminecraft[_ -]?(?:installer|launcher|setup)/i, domains: ['minecraft.net', 'mojang.com', 'microsoft.com', 'xbox.com'] },
  { name: 'Notion', re: /\bnotion[_ -]?setup|\bnotion\s?\d/i, domains: ['notion.so', 'notion.com', 'notion-static.com'] },
  { name: 'Obsidian', re: /\bobsidian[_ -]?\d|\bobsidian[_ -]?setup/i, domains: ['obsidian.md', 'github.com', 'githubusercontent.com'] },
  { name: 'CapCut', re: /\bcapcut/i, domains: ['capcut.com', 'bytedance.com'] },
  { name: 'Kling AI', re: /\bkling[_ -]?ai/i, domains: ['klingai.com', 'kuaishou.com'] },
  { name: 'Luma Dream Machine', re: /\bluma[_ -]?(?:ai|dream)|\bdream[_ -]?machine/i, domains: ['lumalabs.ai'] },
  { name: 'Canva', re: /\bcanva[_ -]?(?:setup|desktop|dream)/i, domains: ['canva.com'] },
  { name: 'Grammarly', re: /\bgrammarly/i, domains: ['grammarly.com'] },
  { name: '1Password', re: /\b1password/i, domains: ['1password.com', '1password.ca', '1password.eu'] },
  { name: 'Opera', re: /\bopera(?:gx)?[_ -]?setup|\boperasetup/i, domains: ['opera.com'] },
];
