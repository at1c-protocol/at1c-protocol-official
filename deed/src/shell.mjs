export const shell=(css,code,box)=>`<!DOCTYPE html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>AT1C Deed of Life</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style id="css">${css}</style>
</head>
<body>
<header class="scene"><div class="bar"><b>AT1C Deed of Life</b><span>Nothing you type leaves this computer.</span></div><div class="cross" id="cross"><div class="bank l"></div><div class="bank r"></div><div class="ripple" style="left:20%;top:48%;width:70px"></div><div class="ripple" style="left:44%;top:86%;width:110px"></div><div class="ripple" style="left:66%;top:42%;width:60px"></div><span></span><div class="home" id="home"><svg viewBox="0 0 120 100" role="img" aria-label="Home, on the far bank"><path d="M10 48 60 12l50 36z" fill="#8a4b36"/><path d="M20 47h80v45H20z" fill="#d9d2c3"/><path class="win" d="M30 57h18v16H30zM72 57h18v16H72z"/><path d="M53 64h14v28H53z" fill="#5b3a2b"/></svg></div></div></header>
<main id="main" tabindex="-1" style="outline:0"></main>
<noscript><p style="padding:20px">This page needs JavaScript. Open the file in Firefox, Chrome, Edge or Safari on a computer.</p></noscript>
<script type="application/json" id="box">${box}</script>
<script id="code">${code}</script>
</body>
</html>
`
