// A cell membrane of some forty thousand beads, drawn far to near as shaded spheres with depth of field.
// membrane(canvas) returns { send(kind), pause(bool), still(seconds) }.
function membrane(canvas){
  const gl=canvas.getContext('webgl2',{antialias:false,alpha:false,powerPreference:'high-performance'});
  if(!gl) return null;
  const common=`#version 300 es
  precision highp float;
  uniform float T; uniform vec2 RES; uniform vec4 HIT; uniform float KIND;
  const vec3 CAM=vec3(0.,1.02,0.);
  float hill(vec2 p){ float d=p.y+3.4; float fold=sin(p.x*.62-p.y*.95+.9); float f2=sin(p.x*1.15+p.y*.55-1.1);
    return .30*fold*smoothstep(-.3,-2.2,p.y)+.13*f2+.23*p.x*smoothstep(.0,-3.,p.y)-.035*d*d-.17; }
  float swell(vec2 p,float t){
    return .085*sin(p.x*1.25+t*.33+sin(p.y*.8+t*.16)*1.2)+.06*sin(p.y*1.9-t*.27+p.x*.55)+.022*sin(p.x*3.7+p.y*3.1+t*.5); }
  float hit(vec2 p,out float glow){
    float a=T-HIT.z; glow=0.; if(HIT.w<.5||a<0.||a>7.) return 0.;
    float d=length(p-HIT.xy);
    if(KIND>.5){
      float front=a*1.15, ring=exp(-pow((d-front)*3.6,2.))*exp(-a*.75);
      float clasp=smoothstep(0.,.35,a)*(1.-smoothstep(2.6,4.4,a));
      glow=ring*.8+clasp*exp(-d*d*9.)*1.5;
      return ring*.11*cos((d-front)*9.)+clasp*.10*exp(-d*d*22.);
    }
    float open=smoothstep(-.1,.3,a)*(1.-smoothstep(.7,2.2,a));
    return -.34*open*exp(-d*d*13.)+.03*exp(-pow((d-a*.8)*5.,2.))*exp(-a);
  }
  vec4 project(vec3 w){
    vec3 d=w-CAM; float c=cos(.17),s=sin(.17); vec3 v=vec3(d.x,c*d.y-s*d.z,s*d.y+c*d.z);
    float asp=RES.x/RES.y, f=asp>1.?1.62:1.25; float down=asp>1.?.14:.40; return vec4(v.x*f/max(asp,.8),v.y*f+down*v.z,0.,-v.z); }
  `;
  const vs=common+`
  layout(location=0) in vec4 a; // x, z, size, seed
  out vec3 vN; out float vSoft,vFade,vGlow,vSeed,vDist,vTone;
  void main(){
    vec2 p=a.xy; float g; float y=hill(p)+swell(p,T)+hit(p,g);
    float e=.02,g2; float yx=hill(p+vec2(e,0.))+swell(p+vec2(e,0.),T)+hit(p+vec2(e,0.),g2);
    float yz=hill(p+vec2(0.,e))+swell(p+vec2(0.,e),T)+hit(p+vec2(0.,e),g2);
    vN=normalize(vec3(y-yx,e,y-yz));
    vec3 w=vec3(p.x,y,p.y); vec4 c=project(w); float z=c.w;
    float r=a.z*(1.+.35*min(g,1.)); float f=RES.x/RES.y>1.?1.62:1.25;
    float px=r*f*RES.y*.5/z*2.;
    float coc=abs(1./z-1./2.75)*RES.y*.060; coc=max(coc-RES.y*.0012,0.);
    gl_Position=vec4(c.xy,0.,z); gl_PointSize=min(px+coc+1.5,RES.y*.34);
    vSoft=clamp((coc+1.5)/(px+coc+1.5),.02,1.); vFade=pow(px/(px+coc*.55),1.15);
    vGlow=g; vSeed=a.w; vDist=z; vTone=swell(p*.7+3.,T*.6);
  }`;
  const fs=common+`
  in vec3 vN; in float vSoft,vFade,vGlow,vSeed,vDist,vTone; out vec4 o;
  void main(){
    vec2 q=gl_PointCoord*2.-1.; q.y=-q.y; float d=length(q); if(d>1.) discard;
    float a=1.-smoothstep(1.-vSoft,1.,d);
    float k=min(d/max(1.-vSoft*.5,.3),.999); vec2 m=d>1e-4?q/d*k:vec2(0.);
    vec3 n=vec3(m,sqrt(1.-k*k));
    vec3 key=normalize(vec3(.62,.62,-.5)), fill=normalize(vec3(-.7,.35,.6));
    float lam=dot(n,key), wrap=clamp((lam+.55)/1.55,0.,1.);
    float sheet=clamp(dot(vN,key)*1.05+.12,0.,1.);
    float ao=smoothstep(-.75,.75,dot(n,vN));
    float rim=pow(1.-n.z,3.)*smoothstep(-.2,.9,n.y*.8+n.x*.5);
    vec3 h=normalize(key+vec3(0.,0.,1.)); float sp=pow(max(dot(n,h),0.),70.);
    vec3 deep=vec3(.010,.016,.022), flesh=vec3(.16,.205,.235), pearl=vec3(.93,.97,1.);
    vec3 col=mix(deep,flesh,smoothstep(.0,.55,wrap*ao));
    col=mix(col,pearl,smoothstep(.45,1.,wrap)*ao*(.35+.65*sheet));
    col*=.045+1.75*sheet*sheet*sheet+.22*vTone;
    col+=pearl*rim*1.7*sheet*sheet+vec3(1.)*sp*1.1*sheet;
    col+=vec3(.10,.17,.22)*max(dot(n,fill),0.)*.22;
    col*=.86+.28*vSeed;
    float on=clamp(vGlow*1.7-vSeed*1.15,0.,1.); vec3 red=mix(vec3(.30,.0,.012),vec3(1.,.045,.05),wrap)*(.5+.9*ao)+vec3(1.,.62,.55)*(sp*.9+rim*.5);
    col=mix(col,red*1.5,on);
    float far=smoothstep(3.6,7.2,vDist); col=mix(col,vec3(.020,.030,.038),far*.9);
    col*=mix(1.,.5,smoothstep(1.3,.55,vDist));
    col=col/(1.+col*.32); col=pow(max(col,0.),vec3(.4545));
    o=vec4(col,a*vFade);
  }`;
  const bgv=`#version 300 es
  void main(){vec2 p=vec2(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.);gl_Position=vec4(p,0.,1.);}`;
  const bgf=common+`out vec4 o;
  float h(vec2 p){return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453);}
  void main(){ vec2 u=gl_FragCoord.xy/RES; float l=exp(-pow((u.y-.43)*3.3,2.))*smoothstep(.1,.95,u.x);
    vec3 c=vec3(.0036,.0052,.0066)+vec3(.050,.072,.088)*l*l;
    c=pow(c,vec3(.4545))+(h(gl_FragCoord.xy)-.5)/200.; o=vec4(c,1.);}`;
  // The visitor's request: one glossy bead, or a spiked black one that breaks up on the membrane.
  const gvs=common+`
  layout(location=0) in vec4 a; out float vA,vCore; out vec3 vC;
  void main(){
    float t=T-HIT.z, g; vec2 p=HIT.xy; float y=hill(p)+swell(p,T);
    float go=clamp((t+1.1)/1.1,0.,1.); float ease=1.-pow(1.-go,2.2);
    vec3 from=vec3(p.x+1.7,y+1.9,p.y-.7), at=vec3(p.x,y+(KIND>.5?.20:0.),p.y);
    vec3 c=mix(from,at,ease); float life=1., grow=1.;
    if(KIND>.5){ float b=max(t-1.15,0.); vec3 dir=normalize(a.xyz+vec3(1e-4)); c+=a.xyz*.15*(1.+b*1.5)+dir*b*.2*(.4+a.w)+vec3(0.,b*.16,0.); life=1.-smoothstep(.5,2.1,b); grow=1.-.6*smoothstep(0.,1.8,b); }
    else { c.y-=smoothstep(0.,1.5,t)*.75; life=1.-smoothstep(.75,1.5,t); }
    vec4 v=project(c); gl_Position=vec4(v.xy,0.,v.w); float f=RES.x/RES.y>1.?1.62:1.25;
    float r=(KIND>.5?(a.w>.95?.1:.027+.016*a.w):.085)*grow;
    gl_PointSize=(HIT.w<.5||t<-1.1||life<=0.||(KIND<.5&&gl_VertexID>0))?0.:r*f*RES.y/v.w; vA=life*smoothstep(0.,.2,go); vCore=a.w; vC=c; }`;
  const gfs=common+`in float vA,vCore; in vec3 vC; out vec4 o;
  void main(){ vec2 q=gl_PointCoord*2.-1.; q.y=-q.y; float d=length(q); if(d>1.||vA<=0.) discard; vec3 n=vec3(q,sqrt(1.-d*d));
    vec3 key=normalize(vec3(.62,.62,.15)); float l=max(dot(n,key),0.), sp=pow(max(dot(n,normalize(key+vec3(0.,0.,1.))),0.),90.), rim=pow(1.-n.z,2.6);
    vec3 c=KIND>.5?vec3(.006,.004,.006)+vec3(.05,.03,.035)*l+vec3(1.,.72,.6)*(sp*1.3+rim*.38*smoothstep(-.3,.8,n.x+n.y)):vec3(1.,.93,.88)*(.22+.85*l)+sp+rim*.3;
    c=pow(c/(1.+c*.25),vec3(.4545)); o=vec4(c,vA*(1.-smoothstep(.94,1.,d))); }`;
  const prog=(v,f)=>{const p=gl.createProgram();for(const[t,s]of[[gl.VERTEX_SHADER,v],[gl.FRAGMENT_SHADER,f]]){const h=gl.createShader(t);gl.shaderSource(h,s);gl.compileShader(h);if(!gl.getShaderParameter(h,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(h));gl.attachShader(p,h)}gl.linkProgram(p);const u={};for(const n of['T','RES','HIT','KIND'])u[n]=gl.getUniformLocation(p,n);return{p,u}};
  const P=prog(vs,fs),B=prog(bgv,bgf),G=prog(gvs,gfs);
  let seed=7;const rnd=()=>(seed=(seed*16807)%2147483647)/2147483647;
  const pts=[],s=.05;
  for(let z=-8.2,row=0;z<-.42;z+=s*.866,row++){const half=Math.min(7,-z*1.5+1.1);for(let x=-half+(row%2)*s/2;x<half;x+=s)pts.push(x+(rnd()-.5)*.009,z+(rnd()-.5)*.009,s*(.5+.1*rnd()),rnd())}
  const spikes=[0,0,0,1];for(let i=0;i<46;i++){const y=1-2*(i+.5)/46,r=Math.sqrt(1-y*y),f=i*2.39996,k=.72+.42*(i%3===0);spikes.push(Math.cos(f)*r*k,y*k,Math.sin(f)*r*k,rnd()*.9)}
  const vao=d=>{const v=gl.createVertexArray();gl.bindVertexArray(v);gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(d),gl.STATIC_DRAW);gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,4,gl.FLOAT,false,0,0);return{v,n:d.length/4}};
  const beads=vao(pts),germ=vao(spikes);
  gl.enable(gl.BLEND);gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE);
  let t=20,hit=[0,0,0,0],kind=1,scale=Math.min(devicePixelRatio||1,1.75),last=0,slow=0,paused=false,seen=true,raf=0;
  const spot=()=>canvas.clientWidth>canvas.clientHeight?[.78,-2.55]:[.1,-2.6];
  const draw=()=>{const w=Math.round(canvas.clientWidth*scale),h=Math.round(canvas.clientHeight*scale);if(!w||!h)return;if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h}
    gl.viewport(0,0,w,h);
    for(const[q,m,a,n]of[[B,gl.TRIANGLES,beads,3],[P,gl.POINTS,beads,beads.n],[G,gl.POINTS,germ,germ.n]]){if(q===G&&!hit[3])continue;gl.useProgram(q.p);gl.uniform1f(q.u.T,t);gl.uniform2f(q.u.RES,w,h);gl.uniform4f(q.u.HIT,...hit);gl.uniform1f(q.u.KIND,kind);gl.bindVertexArray(a.v);gl.drawArrays(m,0,n)}};
  const tick=now=>{raf=0;const dt=Math.min((now-last)/1000,.05);if(last&&now-last>30){if(++slow>20&&scale>.8){scale*=.8;slow=0}}else slow=Math.max(0,slow-1);last=now;t+=dt;draw();run()};
  const live=()=>seen&&!document.hidden&&(!paused||(hit[3]&&t-hit[2]<6));
  const run=()=>{if(!raf&&live())raf=requestAnimationFrame(tick);else if(!live())last=0};
  new IntersectionObserver(e=>{seen=e[0].isIntersecting;run()}).observe(canvas);
  document.addEventListener('visibilitychange',run);new ResizeObserver(()=>draw()).observe(canvas);
  const still=matchMedia('(prefers-reduced-motion: reduce)');
  const api={send(k){kind=k?1:0;hit=[...spot(),t+1.1,1];if(still.matches){hit[2]=t-.9;paused=true;draw()}else run()},pause(v){paused=v;run()},still(age,k=1){cancelAnimationFrame(raf);raf=0;seen=false;kind=k;hit=age==null?[0,0,0,0]:[...spot(),t-age,1];draw()}};
  if(still.matches)paused=true;draw();run();return api;
}
