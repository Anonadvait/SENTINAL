import * as THREE from "three";
import { buildArchive } from "./archiveModel";

export interface ArchiveView {
  progress: number;
  orbit: number;
  tilt: number;
  still: boolean;
  reduced: boolean;
  covered: boolean;
}

export function mountArchive(host: HTMLElement, view: ArchiveView, onLost: () => void) {
  const renderer = new THREE.WebGLRenderer({antialias:true,alpha:false,powerPreference:"high-performance"});
  renderer.localClippingEnabled = true;
  renderer.toneMapping=THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure=1.18;
  let model: ReturnType<typeof buildArchive>;
  try { model=buildArchive(renderer); } catch (error) { renderer.dispose(); throw error; }
  const camera=new THREE.PerspectiveCamera(36,1,.05,120);
  const focus=new THREE.Vector3();
  const entranceFocus = new THREE.Vector3(0, 2.45, 25.8);
  const canvas=renderer.domElement;
  canvas.setAttribute("aria-hidden","true");
  host.appendChild(canvas);
  let width=1,height=1,portrait=false,frame=0,visible=true;
  let p=view.progress,yaw=view.orbit,pitch=view.tilt,time=0,prior=0,dirty=true;
  const mountedAt = performance.now();
  let entranceDeveloped = view.progress > -.99;
  let pixelRatio = 1;
  let slowFrames = 0;
  const resize=()=>{
    width=Math.max(1,host.clientWidth);height=Math.max(1,host.clientHeight);
    portrait=width<=1024 && height>=width;
    pixelRatio = Math.min(devicePixelRatio || 1, portrait ? 1.35 : 1.6);
    slowFrames = 0;
    renderer.setDrawingBufferSize(width, height, pixelRatio);
    camera.aspect=width/height;
    // Keep the object framed separately from the live HTML text.
    camera.setViewOffset(width,height,portrait?0:-width*.215,portrait?height*.145:height*.012,width,height);
    camera.updateProjectionMatrix();dirty=true;
  };
  resize();
  const anchors=[
    {x:0,y:1.58,z:.25,angle:.57,r:6.65,lift:1.64},
    {x:.26,y:1.76,z:1.06,angle:1.06,r:7.30,lift:1.51},
    {x:11,y:1.20,z:.12,angle:-.36,r:7.15,lift:2.35},
    {x:22,y:1.45,z:.45,angle:.53,r:6.85,lift:2.0},
  ];
  function render(stamp:number) {
    frame=0;
    if(!visible || document.hidden || view.covered)return;
    const elapsed = Math.max(0, (stamp - prior) / 1000);
    prior = stamp;
    const dt = Math.min(.12, elapsed);
    // Sustained slow frames lower only the 3D render resolution. Text stays native.
    slowFrames = !view.still && elapsed > .034 ? slowFrames + 1 : 0;
    if (slowFrames >= 32 && pixelRatio > .85) {
      pixelRatio = Math.max(.85, pixelRatio * .85);
      renderer.setDrawingBufferSize(width, height, pixelRatio);
      slowFrames = 0;
    }
    const target=view.reduced?Math.round(view.progress):view.progress;
    const follow=view.still?1:1-Math.exp(-dt*11);
    const changed=dirty||!view.still||p!==target||yaw!==view.orbit||pitch!==view.tilt;
    if(changed){
      p+= (target-p)*follow;yaw+=(view.orbit-yaw)*follow;pitch+=(view.tilt-pitch)*follow;
      time+=view.still?0:dt;
      const archiveProgress = Math.max(0, p);
      const i=Math.min(2,Math.floor(archiveProgress)),part=THREE.MathUtils.smoothstep(archiveProgress-i,0,1),a=anchors[i],b=anchors[i+1];
      const value=(key:keyof typeof a)=>THREE.MathUtils.lerp(a[key],b[key],part);
      const arc=i>0?Math.sin(part*Math.PI):0;
      focus.set(value("x"),value("y"),value("z"));
      const angle=value("angle")+yaw+.026*Math.sin(time*.37);
      const radius=value("r")*1.19*Math.max(1,(portrait?.85:1.14)/camera.aspect)+arc*2.8;
      camera.position.set(focus.x+Math.sin(angle)*radius,focus.y+value("lift")+pitch*radius+arc*1.5,focus.z+Math.cos(angle)*radius);
      // Centre the entrance, then pass through the doors before banking towards the reader.
      const arrival = THREE.MathUtils.smoothstep(p, -1, 0);
      const fog = model.scene.fog;
      if (fog instanceof THREE.FogExp2) fog.density = .027 + .021 * arrival;
      if (p < 0) {
        const t = arrival;
        const u = 1 - t;
        const distance = portrait ? Math.max(15, 10.7 / camera.aspect) : 12.9;
        const settle = view.still ? 0 : Math.exp(-time * 1.4);
        camera.position.set(
          u*u*u*(1.7 + settle*1.1) + 3*u*u*t*.45 + 3*u*t*t*(-.55) + t*t*t*camera.position.x,
          u*u*u*(2.85 + settle*.16) + 3*u*u*t*2.52 + 3*u*t*t*2.36 + t*t*t*camera.position.y,
          u*u*u*(26+distance+settle*.72) + 3*u*u*t*30 + 3*u*t*t*17 + t*t*t*camera.position.z
        );
        focus.lerp(entranceFocus, u);
      }
      const shiftX = portrait ? 0 : -.215 * arrival;
      const shiftY = portrait ? .12 + .025 * arrival : .026 - .014 * arrival;
      const offsetX = width * shiftX, offsetY = height * shiftY;
      if (camera.view?.offsetX !== offsetX || camera.view?.offsetY !== offsetY) {
        camera.setViewOffset(width, height, offsetX, offsetY, width, height);
      }
      camera.lookAt(focus);
      const filmTime = (stamp - mountedAt) / 1000;
      if (view.still || target > -.97 || filmTime >= 2.1) entranceDeveloped = true;
      const reveal = entranceDeveloped ? 1 : THREE.MathUtils.smoothstep(filmTime, 0, 2.1);
      model.pose(p,time,reveal);
      renderer.render(model.scene,camera);dirty=false;
    }
    if(!view.still)frame=requestAnimationFrame(render);
  }
  function wake(){if(!frame&&visible&&!document.hidden)frame=requestAnimationFrame(render);}
  const sizeObserver=new ResizeObserver(()=>{resize();wake();});sizeObserver.observe(host);
  const visibility=new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;if(visible)wake();});visibility.observe(host);
  document.addEventListener("visibilitychange",wake);
  const lose=(event:Event)=>{event.preventDefault();visible=false;cancelAnimationFrame(frame);onLost();};
  canvas.addEventListener("webglcontextlost",lose);
  render(performance.now());
  return {wake,dispose(){
    cancelAnimationFrame(frame);sizeObserver.disconnect();visibility.disconnect();
    document.removeEventListener("visibilitychange",wake);canvas.removeEventListener("webglcontextlost",lose);
    model.dispose();renderer.dispose();renderer.forceContextLoss();canvas.remove();
  }};
}
