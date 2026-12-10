"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { SentinelBrand } from "./SentinelBrand";
import type { ArchiveView, mountArchive } from "./archiveRenderer";
import s from "./LandingPage.module.css";

const scenes = [
  {id:"hero-section", label:"Overview", short:"Intro", instrument:"Evidence reader", title:"Follow the evidence.", text:"Trace security alerts to their source, compare the evidence, and decide what belongs in your case."},
  {id:"evidence", label:"Source record", short:"Source", instrument:"Optical assembly", title:"Open the original.", text:"At 09:41 UTC, an endpoint sensor recorded a process starting on atlas-07. Open the source record to see where each field came from."},
  {id:"connections", label:"Candidate review", short:"Match", instrument:"Comparison bench", title:"Examine the match.", text:"Two alerts name the same host, two minutes apart. The accounts differ. Review both details before deciding whether the events are related."},
  {id:"investigation", label:"Investigation", short:"Case", instrument:"Case drawer", title:"Build the case.", text:"The analyst links the process event to the Atlas case and leaves the second alert under review. Both source records stay intact."}
];
const detailRows = [
  [["Source","Endpoint sensor"],["Event","process_start"],["Host","atlas-07"],["Timestamp","09:41:00 UTC"]],
  [],
  [["Case","Atlas endpoint review"],["Linked alert","EVT-042"],["Pending review","EVT-043"],["Analyst note","Verify the account activity before linking the second event."]]
];
const comparison = [
  ["Host", "atlas-07", "atlas-07"],
  ["Time (UTC)", "09:41", "09:43"],
  ["Account", "svc-build", "j.lee"],
];

const records = ["EVT–042","EVT–042 × EVT–043","INV–018"];

export function LandingPage() {
  const tour=useRef<HTMLDivElement>(null);
  const host=useRef<HTMLDivElement>(null);
  const view=useRef<ArchiveView>({progress:-1,orbit:0,tilt:0,still:false,reduced:false,covered:false});
  const engine=useRef<ReturnType<typeof mountArchive>|null>(null);
  const drag=useRef<{x:number;angle:number}|null>(null);
  const orbit=useRef(0);
  const [stage,setStage]=useState(-1);
  const atEntrance = stage < 0;
  const poster = atEntrance ? "entrance" : String(stage);
  const [ready,setReady]=useState(false);
  const [paused,setPaused]=useState(false);
  const [reduced,setReduced]=useState(false);
  const [detail,setDetail]=useState(0);
  const dialog=useRef<HTMLDialogElement>(null);
  const still=reduced||paused;

  useEffect(()=>{
    const media=matchMedia("(prefers-reduced-motion: reduce)");
    const preference=()=>{setReduced(media.matches);};
    preference();media.addEventListener("change",preference);
    return ()=>media.removeEventListener("change",preference);
  },[]);
  useEffect(()=>{view.current.still=still;view.current.reduced=reduced;view.current.tilt=0;view.current.orbit=orbit.current;engine.current?.wake();},[still,reduced]);

  useEffect(()=>{
    if(!tour.current||!host.current)return;
    const root=tour.current, surface=host.current, stops=Array.from(root.querySelectorAll<HTMLElement>("[data-stop]"));
    let stopped=false, frame=0;
    let offsets: number[] = [];
    function update(){
      frame=0;
      const y = window.scrollY;
      let i=0;while(i<stops.length-1&&offsets[i+1]<=y)i++;
      const local=i<stops.length-1?Math.max(0,Math.min(1,(y-offsets[i])/Math.max(1,offsets[i+1]-offsets[i]))):0;
      const p = i + local - 1;
      view.current.progress = p;
      setStage(Math.round(p));
      root.style.setProperty("--entrance-weight", String(Math.min(1, Math.max(0, -p))));
      root.style.setProperty("--read",String(Math.max(0,p)/3));engine.current?.wake();
    }
    function schedule(){if(!frame)frame=requestAnimationFrame(update);}
    function measure() {
      offsets = stops.map(el => el.getBoundingClientRect().top + window.scrollY);
      schedule();
    }
    measure();
    const resize = new ResizeObserver(measure);
    resize.observe(root);
    stops.forEach(stop => resize.observe(stop));
    window.addEventListener("scroll",schedule,{passive:true});window.addEventListener("resize",measure);
    if(location.hash)document.getElementById(location.hash.slice(1))?.scrollIntoView({behavior:"instant"});
    cancelAnimationFrame(frame);
    update();
    import("./archiveRenderer").then(({mountArchive})=>{
      if(stopped)return;
      engine.current=mountArchive(surface,view.current,()=>setReady(false));
      setReady(true);
    }).catch(()=>{if(!stopped)setReady(false);});
    return ()=>{stopped=true;cancelAnimationFrame(frame);resize.disconnect();
      window.removeEventListener("scroll",schedule);window.removeEventListener("resize",measure);
      engine.current?.dispose();engine.current=null;};
  },[]);

  function turn(angle:number){
    orbit.current=Math.max(-1.1,Math.min(1.1,angle));view.current.orbit=orbit.current;engine.current?.wake();
  }
  function openRecord(i: number) {
    setDetail(i);
    dialog.current?.showModal();
    view.current.covered = true;
  }
  function resumeScene() {
    view.current.covered = false;
    engine.current?.wake();
  }

  return <div className={s.page} data-still={still}>
    <a className={s.skip} href="#hero-section">Skip to archive overview</a>
    <header className={s.header}><a href="#entrance" aria-label="Sentinel home"><SentinelBrand /></a>
      <nav aria-label="Account"><Link href="/login">Sign in</Link><Link className={s.account} href="/register">Create account <span aria-hidden="true">↗</span></Link></nav>
    </header>
    <main>
      <div className={s.tour} ref={tour}>
        <div className={s.stage}>
          <picture className={s.poster} aria-hidden="true">
            <source media="(max-width: 1024px) and (orientation: portrait)" srcSet={`/archive/mobile-${poster}.webp`}/>
            <img alt="" src={`/archive/station-${poster}.webp`}/>
          </picture>
          <div className={s.canvas} ref={host} data-ready={ready}/>
          <div className={s.scrim} aria-hidden="true"/>
          <div className={s.entranceShade} aria-hidden="true"/>
          {ready && !atEntrance && <div className={s.inspection} aria-label="Rotate the instrument using the left and right arrow keys" role="group" tabIndex={0}
            onKeyDown={e=>{if(e.key==="ArrowLeft"||e.key==="ArrowRight"){e.preventDefault();turn(orbit.current+(e.key==="ArrowLeft"?-.18:.18));}}}
            onPointerDown={e=>{if(e.button!==0)return;drag.current={x:e.clientX,angle:view.current.orbit};e.currentTarget.setPointerCapture(e.pointerId);}}
            onPointerUp={()=>{drag.current=null;}} onLostPointerCapture={()=>{drag.current=null;}}
            onPointerLeave={()=>{if(!drag.current){view.current.orbit=orbit.current;view.current.tilt=0;engine.current?.wake();}}}
            onPointerMove={e=>{
              if(drag.current){turn(drag.current.angle-(e.clientX-drag.current.x)*.006);return;}
              if(still||e.pointerType!=="mouse")return;
              const rect=e.currentTarget.getBoundingClientRect();
              view.current.orbit=orbit.current+((e.clientX-rect.left)/rect.width-.5)*.35;
              view.current.tilt=((e.clientY-rect.top)/rect.height-.5)*.14;engine.current?.wake();
            }}/>}
          {!atEntrance && <div className={s.caption}><span className={s.plateIndex}>0{stage + 1} / 04</span><span>{scenes[stage].instrument}</span>
            {ready && <span className={s.hint}>Drag to rotate</span>}</div>}
        </div>
        <div className={s.controls}>
          <div className={s.dock}>
            {atEntrance ? (
              <a className={s.enterArchive} href="#hero-section">
                <span className={s.scrollMark} aria-hidden="true">&#8595;</span>
                Scroll to enter
              </a>
            ) : <nav aria-label="Archive chapters">{scenes.map((scene,i)=><a key={scene.id} href={`#${scene.id}`} aria-current={stage===i?"step":undefined} aria-label={scene.label}><i/><span className={s.longName}>{scene.label}</span><span className={s.shortName}>{scene.short}</span></a>)}</nav>}
            {ready&&!reduced&&<button onClick={()=>setPaused(!paused)} aria-label={paused?"Resume motion":"Pause motion"} aria-pressed={paused}><span className={s.motionIcon} data-paused={paused} aria-hidden="true"/><span className={s.motionText}>{paused?"Resume motion":"Pause motion"}</span></button>}
          </div>
        </div>
        <section id="entrance" tabIndex={-1} data-stop className={s.entrance} aria-labelledby="entrance-title">
          <div className={s.entranceTitle}>
            <p>Investigative intelligence</p>
            <h1 id="entrance-title">Sentinel</h1>
          </div>
        </section>
        {scenes.map((scene,i)=><section key={scene.id} data-stop tabIndex={-1} id={scene.id} className={s.stop} aria-labelledby={`scene-${i}`}>
          <div className={s.copy}><p className={s.label}><i/> {i===0?"Security investigations":scene.label}</p>
            {i===0?<h2 id="scene-0" className={s.overviewTitle}>Follow the <br/>evidence.</h2>:<h2 id={`scene-${i}`}>{scene.title}</h2>}
            <p className={s.lede}>{scene.text}</p>
            <div className={s.actions}>{i===0?<a className={s.primary} href="#evidence">Explore the archive <span aria-hidden="true">↓</span></a>:
              <button className={s.primary} onClick={()=>openRecord(i-1)}>Inspect sample <span aria-hidden="true">＋</span></button>}
              {i>0&&i<3&&<a className={s.next} href={`#${scenes[i+1].id}`}>Next chapter <span aria-hidden="true">↓</span></a>}
              {i===3&&<a className={s.next} href="#access">Workspace <span aria-hidden="true">↓</span></a>}
            </div>
          </div>
        </section>)}
      </div>
      <section className={s.access} id="access"><div><h2>Open your workspace.</h2><p>Sign in to continue an investigation or create a verified account.</p></div><div className={s.actions}><Link href="/register" className={s.primary}>Create account ↗</Link><Link className={s.next} href="/login">Sign in</Link></div></section>
    </main>
    <dialog className={s.dialog} ref={dialog} aria-labelledby="sample-title" onClose={resumeScene} onClick={e=>{if(e.target===dialog.current)dialog.current.close();}}>
      <div>
        <p className={s.label}>Sample evidence <span>/ {records[detail]}</span></p>
        <h2 id="sample-title">{["Process started", "Alert comparison", "Atlas endpoint review"][detail]}</h2>
        {detail === 1 ? <>
          <table className={s.comparison}>
            <caption className={s.srOnly}>Fields from the two sample alerts</caption>
            <thead><tr><th scope="col">Field</th><th scope="col">EVT–042</th><th scope="col">EVT–043</th></tr></thead>
            <tbody>{comparison.map(([field, left, right]) => <tr key={field}><th scope="row">{field}</th><td>{left}</td><td>{right}</td></tr>)}</tbody>
          </table>
          <p className={s.reviewNote}>The host matches. The different accounts still need review.</p>
        </> : <dl>{detailRows[detail].map(([key,val]) => <div key={key}><dt>{key}</dt><dd>{val}</dd></div>)}</dl>}
        <form method="dialog"><button className={s.primary}>Close record</button></form>
      </div>
    </dialog>
  </div>;
}

