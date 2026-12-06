// Made with MetalForge — https://metalforge.xyz (free edition). Please keep this credit, or link back to MetalForge from your site.
"use strict";(()=>{var C={text:"Searching",speed:1,scale:1,density:1,swirl:2.2,rimLight:1,drift:1,backColor:"#07090f",smokeColor:"#a9b3c7",lightColor:"#ffd9a8",underColor:"#3d5bff",textColor:"#ffffff",glowColor:"#a9c1ff",height:80,pad:72,fit:!0,width:320,rim:.65,rimColor:"#ffffff",refract:.4,gloss:.4,glossColor:"#ffffff",inner:.5,scrim:.3,shadow:.55,shadowBlur:24,shadowY:12,shadowColor:"#000000",halo:.22,fontSize:25,weight:500,tracking:-.005,textGlow:.45,shimmer:.35,shimmerSpeed:1,dots:!0,morph:!0,stiffness:190,damping:19},he=39.55,pe=`#version 300 es
in vec2 aP; void main(){ gl_Position = vec4(aP, 0.0, 1.0); }`,ge=`#version 300 es
precision highp float;
out vec4 o;
uniform vec2 uCenter;
uniform float uHW, uHH, uDpr, uPhase, uScale;
uniform vec4 uK;
uniform vec3 uBack, uSmoke, uLight, uUnder;
uniform float uScrim, uRim, uRefr, uGloss, uInner, uShadow, uShadowBlur, uShadowY, uHalo;
uniform vec3 uRimC, uGlossC, uShadowC, uHaloC;

vec2 h22(vec2 p){ vec3 q = fract(vec3(p.xyx) * vec3(0.1031, 0.1030, 0.0973)); q += dot(q, q.yzx + 33.33); return fract((q.xx + q.yz) * q.zy); }
float gn(vec2 p){
  vec2 i = floor(p), f = fract(p);
  vec2 u = f * f * f * (f * (f * 6.0 - 15.0) + 10.0);
  float a = dot(h22(i) * 2.0 - 1.0, f);
  float b = dot(h22(i + vec2(1.0, 0.0)) * 2.0 - 1.0, f - vec2(1.0, 0.0));
  float c = dot(h22(i + vec2(0.0, 1.0)) * 2.0 - 1.0, f - vec2(0.0, 1.0));
  float d = dot(h22(i + vec2(1.0, 1.0)) * 2.0 - 1.0, f - vec2(1.0, 1.0));
  return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);
}
float fbm(vec2 p){
  float s = 0.0, a = 0.5;
  mat2 m = mat2(1.6, 1.2, -1.2, 1.6);
  for (int i = 0; i < 5; i++){ s += a * gn(p); p = m * p + vec2(17.1, 3.7); a *= 0.5; }
  return 0.5 + 1.1 * s;
}
float fbm3(vec2 p){
  float s = 0.0, a = 0.5;
  mat2 m = mat2(1.6, 1.2, -1.2, 1.6);
  for (int i = 0; i < 3; i++){ s += a * gn(p); p = m * p + vec2(17.1, 3.7); a *= 0.5; }
  return 0.5 + 1.25 * s;
}
float sdCap(vec2 p, float hw, float hh){ return length(vec2(max(abs(p.x) - (hw - hh), 0.0), p.y)) - hh; }

vec3 smoke(vec2 uv, float t, float sc, vec4 k){
  vec2 q = uv * sc * 0.32 + vec2(t * 0.06 * k.w, 0.0);
  vec2 a = vec2(fbm3(q * 1.2 + vec2(0.0, -t * 0.15)), fbm3(q * 1.2 + vec2(4.0, 1.0) + t * 0.1));
  vec2 b = q * 1.6 + k.y * a + vec2(-t * 0.1, t * 0.05);
  float s1 = fbm(b);
  float s2 = fbm(b + vec2(-0.06, 0.08));
  float dens = clamp(smoothstep(0.42, 0.85, s1) * k.x, 0.0, 1.0);
  float lit = clamp((s1 - s2) * 9.0, 0.0, 1.0);
  vec3 bg = uBack + uUnder * 0.35 * (1.0 - smoothstep(-1.0, 0.6, uv.y));
  vec3 sm = uSmoke * (0.55 + 0.45 * smoothstep(0.4, 0.9, s1)) + uLight * lit * k.z;
  return mix(bg, sm, dens);
}

void main(){
  vec2 p = gl_FragCoord.xy - uCenter;
  float d = sdCap(p, uHW, uHH);

  float blur = max(uShadowBlur * uDpr, 1.0);
  float ds = sdCap(p + vec2(0.0, uShadowY * uDpr), uHW, uHH);
  float s = clamp(1.0 - (ds + blur * 0.2) / (blur * 1.2), 0.0, 1.0);
  float sa = uShadow * s * s * (3.0 - 2.0 * s);
  float ha = d > 0.0 ? uHalo * exp(-d / (blur * 0.5 + 1.0)) : 0.0;
  vec4 back = vec4(uHaloC * ha + uShadowC * sa * (1.0 - ha), ha + sa * (1.0 - ha));
  if (d > 2.5 * uDpr){ o = back; return; }

  vec2 uv = p / uHH;
  float A = uHW / uHH;
  vec2 nv = vec2(sign(p.x) * max(abs(p.x) - (uHW - uHH), 0.0), p.y);
  vec2 n = nv / max(length(nv), 1e-4);
  float edge = clamp(-d / (uHH * 0.95), 0.0, 1.0);
  vec2 uvr = uv + n * pow(1.0 - edge, 3.0) * uRefr * 0.55;

  vec3 col = smoke(uvr, uPhase, uScale, uK);
  float band = uScrim * (1.0 - smoothstep(0.15, 1.0, abs(uv.y))) * (1.0 - smoothstep(A - 1.4, A - 0.2, abs(uv.x)));
  col = clamp(mix(col, uBack, band), 0.0, 1.0);

  float e2 = clamp(-d / (uHH * 0.55), 0.0, 1.0);
  col *= 1.0 - uInner * 0.55 * pow(1.0 - e2, 2.0);

  float gy = p.y / uHH;
  float dg = sdCap(p - vec2(0.0, uHH * 0.42), max(uHW - uHH * 0.35, uHH * 0.5), uHH * 0.42);
  float gl = (1.0 - smoothstep(-uHH * 0.25, uHH * 0.08, dg)) * smoothstep(-0.1, 0.9, gy);
  col = 1.0 - (1.0 - col) * (1.0 - clamp(uGlossC * gl * uGloss * 0.45, 0.0, 1.0));

  vec2 L = normalize(vec2(-0.35, 1.0));
  float rimM = 1.0 - smoothstep(0.0, 1.3 * uDpr, abs(d + 1.1 * uDpr));
  float rimI = 0.25 + 0.75 * pow(max(dot(n, L), 0.0), 1.3) + 0.45 * pow(max(dot(n, -L), 0.0), 2.0);
  col = mix(col, uRimC, clamp(rimM * rimI * uRim, 0.0, 1.0));

  float a = clamp(0.5 - d, 0.0, 1.0);
  o = vec4(clamp(col, 0.0, 1.0) * a, a) + back * (1.0 - a);
}`,be=`
.mfsp{position:relative;display:inline-block;vertical-align:middle;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Inter","Segoe UI",system-ui,sans-serif;-webkit-font-smoothing:antialiased;user-select:none;-webkit-user-select:none;line-height:1.2}
.mfsp-cv{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);pointer-events:none}
.mfsp-tx{position:absolute;left:0;top:0;right:0;bottom:0;display:flex;align-items:center;justify-content:center;pointer-events:none}
.mfsp-row{position:relative;display:inline-flex;align-items:baseline;white-space:pre;color:var(--mfsp-ink);transition:color .4s ease;text-shadow:0 0 calc(var(--mfsp-gl) * 14px) color-mix(in srgb,var(--mfsp-glow) clamp(0%,calc(var(--mfsp-gl) * 60%),100%),transparent),0 1px 2px rgba(0,0,0,calc(var(--mfsp-gl) * .22))}
.mfsp-ch{display:inline-block}
.mfsp-ch.mfsp-out{position:absolute;top:0}
.mfsp-ch>i{font-style:normal;display:inline-block;animation:mfsp-wave var(--mfsp-shd) ease-in-out infinite;animation-delay:calc(var(--n) * 70ms)}
@keyframes mfsp-wave{0%,100%{opacity:calc(1 - var(--mfsp-sh) * .5);transform:none}45%{opacity:1;transform:translateY(-.04em)}}
.mfsp-dots{display:inline-flex;margin-left:.02em}
.mfsp-dots[hidden]{display:none}
.mfsp-dots b{font-weight:inherit;display:inline-block;animation:mfsp-dot 1.2s ease-in-out infinite}
.mfsp-dots b:nth-child(2){animation-delay:.16s}
.mfsp-dots b:nth-child(3){animation-delay:.32s}
@keyframes mfsp-dot{0%,80%,100%{opacity:.45;transform:none}35%{opacity:1;transform:translateY(-.1em)}}
@media (prefers-reduced-motion:reduce){.mfsp-ch>i,.mfsp-dots b{animation:none}}`,ve=["uCenter","uHW","uHH","uDpr","uPhase","uScale","uK","uBack","uSmoke","uLight","uUnder","uScrim","uRim","uRefr","uGloss","uInner","uShadow","uShadowBlur","uShadowY","uHalo","uRimC","uGlossC","uShadowC","uHaloC"];function k(m){let n=parseInt(String(m).replace("#",""),16)||0;return[(n>>16&255)/255,(n>>8&255)/255,(n&255)/255]}function re(m,n){let f=C[m];if(f===void 0||n===void 0||n===null)return f;if(typeof f=="boolean")return n===!0||n==="true"||n===""||n===m.toLowerCase();if(typeof f=="number"){let s=Number(n);return Number.isFinite(s)?s:f}if(m.endsWith("Color")){let s=String(n).trim();return/^#?[0-9a-f]{6}$/i.test(s)?(s.startsWith("#")?s:`#${s}`).toLowerCase():f}return String(n).replace(/[\r\n\t]+/g," ").slice(0,32)}function ye(m,n){let f=0,s=0,g=0,e=1/240,v=[];for(;g<2.5;){for(let a=0;a<4;a++){let h=-m*(f-1)-n*s;s+=h*e,f+=s*e,g+=e}if(v.push(f),g>.15&&Math.abs(f-1)<.002&&Math.abs(s)<.01)break}v[v.length-1]=1;let _=typeof CSS<"u"&&CSS.supports&&CSS.supports("animation-timing-function","linear(0, 1)");return{duration:Math.round(g*1e3),easing:_?`linear(0, ${v.map(a=>a.toFixed(4)).join(", ")})`:"cubic-bezier(.3,1.25,.5,1)"}}function N(m,n={},f={}){let s=m.ownerDocument||document;if(!s.getElementById("mfsp-style")){let o=s.createElement("style");o.id="mfsp-style",o.textContent=be,s.head.appendChild(o)}let g=f.zoom||(()=>1),e={...C};for(let o of Object.keys(n))o in C&&(e[o]=re(o,n[o]));let v=he,_=!1,a=s.createElement("div");a.className="mfsp",a.setAttribute("role","status"),a.setAttribute("aria-live","polite");let h=s.createElement("canvas");h.className="mfsp-cv";let D=s.createElement("div");D.className="mfsp-tx";let p=s.createElement("span");p.className="mfsp-row";let H=s.createElement("span");H.className="mfsp-dots",H.innerHTML="<b>.</b><b>.</b><b>.</b>",p.appendChild(H),D.appendChild(p),a.append(h,D),m.appendChild(a);let t=h.getContext("webgl2",{premultipliedAlpha:!0,antialias:!1,alpha:!0,preserveDrawingBuffer:!!f.preserve}),q=!t,l={};if(t){let o=(r,d)=>{let u=t.createShader(r);if(t.shaderSource(u,d),t.compileShader(u),!t.getShaderParameter(u,t.COMPILE_STATUS))throw new Error(t.getShaderInfoLog(u));return u},i=t.createProgram();if(t.attachShader(i,o(t.VERTEX_SHADER,pe)),t.attachShader(i,o(t.FRAGMENT_SHADER,ge)),t.bindAttribLocation(i,0,"aP"),t.linkProgram(i),!t.getProgramParameter(i,t.LINK_STATUS))throw new Error(t.getProgramInfoLog(i));t.useProgram(i),t.bindBuffer(t.ARRAY_BUFFER,t.createBuffer()),t.bufferData(t.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),t.STATIC_DRAW),t.enableVertexAttribArray(0),t.vertexAttribPointer(0,2,t.FLOAT,!1,0,0);for(let r of ve)l[r]=t.getUniformLocation(i,r);h.addEventListener("webglcontextlost",r=>{r.preventDefault(),q=!0,F()})}else a.style.background=`linear-gradient(180deg,${e.backColor},${e.underColor})`,a.style.borderRadius="999px";let b=0,A=0,y=0,R=0,M=0,E=0;function ae(){let o=Math.min((window.devicePixelRatio||1)*g(),f.maxDpr||4),i=Math.ceil(e.shadowBlur*1.5+Math.abs(e.shadowY)+10+e.halo*24),r=Math.ceil(Math.max(y,b)*2*1.12)+2*i,d=Math.ceil(e.height)+2*i;(r>R||r<R*.72||d!==M||o!==E)&&(R=r,M=d,E=o,h.style.width=`${R}px`,h.style.height=`${M}px`,h.width=Math.round(R*E),h.height=Math.round(M*E))}let P=null,K=o=>{let i=s.createElement("span");i.className="mfsp-ch";let r=s.createElement("i");return r.textContent=o,i.appendChild(r),i},V=()=>[...p.querySelectorAll(".mfsp-ch:not(.mfsp-out)")],X=()=>V().forEach((o,i)=>o.firstChild.style.setProperty("--n",i));function U(){a.style.setProperty("--mfsp-ink",e.textColor),a.style.setProperty("--mfsp-glow",e.glowColor),a.style.setProperty("--mfsp-gl",e.textGlow),a.style.setProperty("--mfsp-sh",e.shimmer),a.style.setProperty("--mfsp-shd",`${(1.9/Math.max(e.shimmerSpeed,.05)).toFixed(3)}s`),p.style.fontSize=`${e.fontSize}px`,p.style.fontWeight=String(e.weight),p.style.letterSpacing=`${e.tracking}em`,H.hidden=!e.dots,a.style.height=`${e.height}px`,a.setAttribute("aria-label",(P||"")+(e.dots?"\u2026":""))}function L(){let o=p.offsetWidth;y=Math.max(e.fit?o/2+e.pad:e.width/2,e.height/2+6),b||(b=y)}function z(o,i){if(o=String(o??""),o===P)return L();let r=V(),d=P??"";if(P=o,a.setAttribute("aria-label",o+(e.dots?"\u2026":"")),!i||!e.morph||!a.isConnected||!a.getClientRects().length||!p.animate){r.forEach(c=>c.remove()),p.querySelectorAll(".mfsp-out").forEach(c=>c.remove());for(let c of o)p.insertBefore(K(c),H);return X(),L()}let u=0;for(;u<d.length&&u<o.length&&d[u]===o[u];)u++;let w=0;for(;w<d.length-u&&w<o.length-u&&d[d.length-1-w]===o[o.length-1-w];)w++;let W=r.slice(u,d.length-w),te=[...r.slice(0,u),...r.slice(d.length-w),H],fe=new Map(te.map(c=>[c,c.getBoundingClientRect().left])),ue=W.map(c=>c.getBoundingClientRect()),me=r[d.length-w]||H,oe=[...o.slice(u,o.length-w)].map(K);for(let c of oe)p.insertBefore(c,me);for(let c of W)c.classList.add("mfsp-out");let se=p.getBoundingClientRect(),ne=p.offsetWidth?se.width/p.offsetWidth:1;W.forEach((c,S)=>c.style.left=`${(ue[S].left-se.left)/ne}px`),X();let ie=ye(e.stiffness,e.damping);for(let c of te){let S=(fe.get(c)-c.getBoundingClientRect().left)/ne;Math.abs(S)>.3&&c.animate([{transform:`translateX(${S}px)`},{transform:"translateX(0)"}],{duration:ie.duration,easing:ie.easing})}oe.forEach((c,S)=>c.animate([{opacity:0,filter:"blur(6px)",transform:"translateY(.42em) scale(.9)"},{opacity:1,filter:"blur(0px)",transform:"none"}],{duration:520,delay:70+S*28,easing:"cubic-bezier(.2,.8,.2,1)",fill:"backwards"})),W.forEach((c,S)=>{let de=c.animate([{opacity:1,filter:"blur(0px)",transform:"none"},{opacity:0,filter:"blur(6px)",transform:"translateY(-.42em) scale(.9)"}],{duration:260,delay:S*22,easing:"cubic-bezier(.4,0,1,1)",fill:"forwards"});de.onfinish=()=>c.remove()}),L()}let J=-1;function B(){ae();let o=Math.round(b*2);o!==J&&(a.style.width=`${o}px`,J=o),!q&&(t.viewport(0,0,h.width,h.height),t.uniform2f(l.uCenter,h.width/2,h.height/2),t.uniform1f(l.uHW,b*E),t.uniform1f(l.uHH,e.height/2*E),t.uniform1f(l.uDpr,E),t.uniform1f(l.uPhase,v),t.uniform1f(l.uScale,e.scale),t.uniform4f(l.uK,e.density,e.swirl,e.rimLight,e.drift),t.uniform3fv(l.uBack,k(e.backColor)),t.uniform3fv(l.uSmoke,k(e.smokeColor)),t.uniform3fv(l.uLight,k(e.lightColor)),t.uniform3fv(l.uUnder,k(e.underColor)),t.uniform1f(l.uScrim,e.scrim),t.uniform1f(l.uRim,e.rim),t.uniform1f(l.uRefr,e.refract),t.uniform1f(l.uGloss,e.gloss),t.uniform1f(l.uInner,e.inner),t.uniform1f(l.uShadow,e.shadow),t.uniform1f(l.uShadowBlur,e.shadowBlur),t.uniform1f(l.uShadowY,e.shadowY),t.uniform1f(l.uHalo,e.halo),t.uniform3fv(l.uRimC,k(e.rimColor)),t.uniform3fv(l.uGlossC,k(e.glossColor)),t.uniform3fv(l.uShadowC,k(e.shadowColor)),t.uniform3fv(l.uHaloC,k(e.glowColor)),t.clearColor(0,0,0,0),t.clear(t.COLOR_BUFFER_BIT),t.drawArrays(t.TRIANGLES,0,3))}let le=typeof matchMedia=="function"&&matchMedia("(prefers-reduced-motion: reduce)").matches;function ce(o){_||(v+=o*e.speed*(le?.35:1));let i=Math.ceil(o/.008),r=i?o/i:0;for(let d=0;d<i;d++){let u=-e.stiffness*(b-y)-e.damping*A;A+=u*r,b+=A*r}Math.abs(b-y)<.02&&Math.abs(A)<.02&&(b=y,A=0)}let x=0,T=0,Y=!0,Q=()=>!q&&Y&&!s.hidden;function Z(o){x=0;let i=T?Math.min(.05,(o-T)/1e3):0;T=o,ce(i),B(),Q()&&(x=requestAnimationFrame(Z))}function G(){!x&&Q()&&(T=0,x=requestAnimationFrame(Z))}function F(){x&&cancelAnimationFrame(x),x=0}let I=typeof IntersectionObserver=="function"?new IntersectionObserver(o=>{Y=o[o.length-1].isIntersecting,Y?G():F()}):null;I&&I.observe(a);let ee=()=>s.hidden?F():G();s.addEventListener("visibilitychange",ee);let O=()=>{x||B()};return U(),z(e.text,!1),s.fonts&&s.fonts.ready&&s.fonts.ready.then(()=>{L(),b=y,O()}),B(),G(),{el:a,canvas:h,values:()=>({...e}),target:()=>({w:y*2,h:e.height}),redraw:O,set(o){let i=!1;for(let r of Object.keys(o||{}))r in C&&(e[r]=re(r,o[r]),r==="text"&&(i=!0));U(),i?z(e.text,!0):L(),O()},reset(){Object.assign(e,C),U(),z(e.text,!0),O()},dispose(){if(F(),I&&I.disconnect(),s.removeEventListener("visibilitychange",ee),t){let o=t.getExtension("WEBGL_lose_context");o&&o.loseContext()}a.remove()},debug:{freeze(o=!0){_=o},at(o){v=o,b=y,A=0},render:B,get phase(){return v}}}}var we=Object.keys(C),$=Object.fromEntries(we.map(m=>[m.toLowerCase(),m])),j=class extends HTMLElement{static get observedAttributes(){return Object.keys($)}constructor(){super(),this._g=null,this._pending={}}connectedCallback(){if(this._g||this._booting)return;this._booting=!0,this.style.display||(this.style.display="inline-block"),this.style.verticalAlign||(this.style.verticalAlign="middle");let n=()=>{if(this._booting=!1,!this.isConnected||this._g)return;let f={};for(let s of this.getAttributeNames()){let g=$[s];g&&(f[g]=this.getAttribute(s))}Object.assign(f,this._pending),this._pending={},this._g=N(this,f),this.dispatchEvent(new CustomEvent("ready"))};document.readyState==="complete"?setTimeout(n,0):window.addEventListener("load",()=>setTimeout(n,0),{once:!0})}disconnectedCallback(){this._g&&(this._g.dispose(),this._g=null)}attributeChangedCallback(n,f,s){let g=$[n];g&&this.set({[g]:s})}set(n){this._g?this._g.set(n):Object.assign(this._pending,n)}get text(){return this._g?this._g.values().text:this._pending.text??this.getAttribute("text")??C.text}set text(n){this.set({text:n})}};typeof customElements<"u"&&!customElements.get("smoke-pill")&&customElements.define("smoke-pill",j);globalThis.MFSmokePill={DEFAULTS:C,createSmokePill:N};if(typeof document<"u"&&document.currentScript&&!globalThis.MF_SMOKEPILL_NO_AUTO){let m=()=>{document.querySelector("smoke-pill")||document.body.appendChild(document.createElement("smoke-pill"))};document.readyState==="loading"?document.addEventListener("DOMContentLoaded",m,{once:!0}):m()}})();

;Object.assign(MFSmokePill.DEFAULTS,{"text":"O N D V V","speed":1.2,"scale":1.32,"density":0.59,"swirl":1.74,"backColor":"#384d38","height":46,"pad":125,"rim":0.48,"shadow":0.15,"shadowBlur":22,"shadowY":11,"shadowColor":"#1b362b","fontSize":35,"weight":800,"tracking":0.085,"textGlow":0.51,"shimmer":0.66,"shimmerSpeed":0.73,"stiffness":219,"damping":23});
