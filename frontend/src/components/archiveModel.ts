import * as THREE from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";

type Parent = THREE.Object3D;
const tau = Math.PI * 2;
const smooth = THREE.MathUtils.smoothstep;

// All three instruments occupy the same floor. The camera travels between them.
export function buildArchive(renderer: THREE.WebGLRenderer) {
  const scene = new THREE.Scene();
  const fog = 0x222829;
  scene.background = new THREE.Color(fog);
  scene.fog = new THREE.FogExp2(fog, .048);
  const environment = new RoomEnvironment();
  const generator = new THREE.PMREMGenerator(renderer);
  const reflections = generator.fromScene(environment, .03);
  environment.dispose();
  generator.dispose();
  scene.environment = reflections.texture;
  scene.environmentIntensity = .8;

  const metal = (color: number, metalness: number, roughness: number) =>
    new THREE.MeshStandardMaterial({ color, metalness, roughness });
  const enamel = metal(0x465052, .74, .33);
  const dark = metal(0x171d20, .75, .3);
  const rubber = metal(0x1c2020, .14, .7);
  const alloy = metal(0xb4bdb8, .95, .24);
  const satin = metal(0x84908c, .88, .34);
  const brass = metal(0xb78752, .89, .25);
  const orange = metal(0xee8143, .5, .32);
  const glass = new THREE.MeshPhysicalMaterial({ color: 0x244343, metalness: .68, roughness: .1, clearcoat: 1 });
  const geometries = new Map<string, THREE.BufferGeometry>();
  const textures: THREE.Texture[] = [];
  // Minute machining marks break up broad highlights on the anodized housing.
  const finishCanvas=document.createElement("canvas");
  finishCanvas.width=finishCanvas.height=128;
  const finishContext=finishCanvas.getContext("2d")!;
  const finish=finishContext.createImageData(128,128);
  let seed=8271;
  function random(){seed=(1664525*seed+1013904223)>>>0;return seed/4294967296;}
  for(let y=0;y<128;y++){
    const row=160+random()*45;
    for(let x=0;x<128;x++){
      const k=(y*128+x)*4, tone=row+random()*38;
      finish.data[k]=finish.data[k+1]=finish.data[k+2]=tone;finish.data[k+3]=255;
    }
  }
  finishContext.putImageData(finish,0,0);
  const finishMap=new THREE.CanvasTexture(finishCanvas);
  finishMap.wrapS=finishMap.wrapT=THREE.RepeatWrapping;finishMap.repeat.set(3,3);
  textures.push(finishMap);
  for(const material of [enamel,alloy,satin,brass]){material.roughnessMap=finishMap;material.bumpMap=finishMap;material.bumpScale=.009;}
  function geometry(key: string, make: () => THREE.BufferGeometry) {
    let value = geometries.get(key);
    if (!value) { value = make(); geometries.set(key, value); }
    return value;
  }
  function group(parent: Parent, x=0, y=0, z=0) {
    const g = new THREE.Group(); g.position.set(x,y,z); parent.add(g); return g;
  }
  function mesh(parent: Parent, geo: THREE.BufferGeometry, mat: THREE.Material, x=0,y=0,z=0) {
    const object = new THREE.Mesh(geo,mat);
    object.position.set(x,y,z); parent.add(object); return object;
  }
  function box(parent: Parent,w:number,h:number,d:number,mat:THREE.Material,x=0,y=0,z=0,r=.035) {
    return mesh(parent,geometry(`box/${w}/${h}/${d}/${r}`,()=>new RoundedBoxGeometry(w,h,d,2,r)),mat,x,y,z);
  }
  function drum(parent: Parent,r:number,depth:number,mat:THREE.Material,x=0,y=0,z=0) {
    const object=mesh(parent,geometry(`drum/${r}/${depth}`,()=>new THREE.CylinderGeometry(r,r,depth,64)),mat,x,y,z);
    object.rotation.x = Math.PI/2; return object;
  }
  function ring(parent: Parent,r:number,thickness:number,mat:THREE.Material,z:number) {
    return mesh(parent,geometry(`ring/${r}/${thickness}`,()=>new THREE.TorusGeometry(r,thickness,10,96)),mat,0,0,z);
  }
  function label(parent: Parent, title: string, sub: string, w:number,h:number,x:number,y:number,z:number) {
    const canvas = document.createElement("canvas");
    canvas.width=768;canvas.height=180;
    const ctx=canvas.getContext("2d")!;
    ctx.fillStyle="#233032";ctx.fillRect(0,0,768,180);
    ctx.fillStyle="#d8dfd5";ctx.font="bold 58px monospace";ctx.fillText(title,24,78);
    ctx.fillStyle="#dba673";ctx.font="30px monospace";ctx.fillText(sub,26,143);
    const map=new THREE.CanvasTexture(canvas);map.colorSpace=THREE.SRGBColorSpace;textures.push(map);
    return mesh(parent,new THREE.PlaneGeometry(w,h),new THREE.MeshBasicMaterial({ map }),x,y,z);
  }
  function ribs(parent:Parent,count:number,r:number,depth:number,z:number,mat:THREE.Material) {
    const g=geometry(`knurl/${depth}`,()=>new THREE.BoxGeometry(.024,.072,depth));
    const ridges=new THREE.InstancedMesh(g,mat,count);
    const tmp=new THREE.Object3D();
    for(let i=0;i<count;i++){
      const angle=tau*i/count;tmp.position.set(-r*Math.sin(angle),r*Math.cos(angle),z);
      tmp.rotation.z=angle;tmp.updateMatrix();ridges.setMatrixAt(i,tmp.matrix);
    }
    parent.add(ridges);
  }
  function bolt(parent: Parent,x:number,y:number,z:number){
    drum(parent,.049,.027,alloy,x,y,z);
    box(parent,.054,.009,.009,rubber,x,y,z+.016,.002).rotation.z=-.65;
  }
  function bench(x:number,width:number) {
    const stand=group(scene,x);
    box(stand,width,.23,2.65,enamel,0,.15,0,.10);
    box(stand,width-.16,.06,2.50,alloy,0,.29,0,.02);
    box(stand,width-.30,.13,2.36,rubber,0,.38,0,.04);
    // Soft contact shadow makes the assemblies sit on the survey floor.
    const mapCanvas=document.createElement("canvas");mapCanvas.width=mapCanvas.height=128;
    const ctx=mapCanvas.getContext("2d")!;
    const shade=ctx.createRadialGradient(64,64,5,64,64,62);shade.addColorStop(0,"rgba(0,0,0,.85)");shade.addColorStop(.52,"rgba(0,0,0,.53)");shade.addColorStop(1,"transparent");
    ctx.fillStyle=shade;ctx.fillRect(0,0,128,128);
    const map=new THREE.CanvasTexture(mapCanvas);textures.push(map);
    mesh(stand,new THREE.PlaneGeometry(width*1.9,5.8),new THREE.MeshBasicMaterial({map,transparent:true,depthWrite:false}),0,.008,0).rotation.x=-Math.PI/2;
    return stand;
  }
  const key=new THREE.DirectionalLight(0xffe6c9,3.2);key.position.set(-4,8,5);scene.add(key);
  const rim=new THREE.DirectionalLight(0xbad7e5,3.6);rim.position.set(5,4,-4);scene.add(rim);
  scene.add(new THREE.HemisphereLight(0xd7e5e3,0x68584a,1.1));
  mesh(scene,new THREE.PlaneGeometry(180,140),metal(0x313b3b,.33,.8),8,-.008,0).rotation.x=-Math.PI/2;
  const grid=new THREE.GridHelper(100,100,0x65706c,0x525d59);grid.position.y=.001;
  grid.material.transparent=true;grid.material.opacity=.30;scene.add(grid);

  // Strata cut into the far wall echo the contour lines on an evidence scan.
  const terrain=new THREE.PlaneGeometry(115,35,210,62);terrain.rotateX(-Math.PI/2);
  const points=terrain.attributes.position;
  for(let i=0;i<points.count;i++){
    const x=points.getX(i),z=points.getZ(i);
    const a=Math.sin(x*.23+z*.38)+.52*Math.sin(x*.49-z*.28)+.22*Math.cos(x*.91+z*.4);
    points.setY(i,Math.max(0,(a+1.15)*2.4+(8-z)*.09));
  }
  terrain.computeVertexNormals();
  mesh(scene,terrain,metal(0x45504f,.27,.82),8,-1.0,-24);
  const contour:number[]=[];
  for(let row=0;row<=62;row+=2){
    for(let col=0;col<210;col++){
      for(const id of [row*211+col,row*211+col+1]) contour.push(points.getX(id),points.getY(id)+.018,points.getZ(id));
    }
  }
  const lines=new THREE.BufferGeometry();lines.setAttribute("position",new THREE.Float32BufferAttribute(contour,3));
  const relief=new THREE.LineSegments(lines,new THREE.LineBasicMaterial({color:0x738078,transparent:true,opacity:.38}));
  relief.position.set(8,-1,-24);scene.add(relief);

  // An inlaid data channel connects the instruments through the travel shots.
  const track=new THREE.CatmullRomCurve3([new THREE.Vector3(-3,.04,-1.6),new THREE.Vector3(1,.04,-1.6),new THREE.Vector3(5,.04,1.0),new THREE.Vector3(8,.04,-.7),new THREE.Vector3(11,.04,-1.6),new THREE.Vector3(15,.04,1.1),new THREE.Vector3(19,.04,.7),new THREE.Vector3(22,.04,-1.6),new THREE.Vector3(27,.04,-1.6)]);
  mesh(scene,new THREE.TubeGeometry(track,180,.019,6,false),brass);
  const tags=new THREE.InstancedMesh(new THREE.BoxGeometry(.12,.026,.07),satin,108);
  const stamp=new THREE.Object3D();
  for(let i=0;i<tags.count;i++){stamp.position.copy(track.getPointAt(i/tags.count));stamp.position.z+=.15;stamp.updateMatrix();tags.setMatrixAt(i,stamp.matrix);}
  scene.add(tags);
  const packets=Array.from({length:5},()=>mesh(scene,geometry("track marker",()=>new THREE.SphereGeometry(.065,12,8)),orange));
  const dust:number[]=[];
  for(let n=0;n<480;n++)dust.push(random()*42-10,random()*7+.12,random()*19-12);
  const grains=new THREE.BufferGeometry();grains.setAttribute("position",new THREE.Float32BufferAttribute(dust,3));
  scene.add(new THREE.Points(grains,new THREE.PointsMaterial({color:0xbab9a3,size:.016,transparent:true,opacity:.40,depthWrite:false})));
  const reader=bench(0,3.65);
  box(reader,1.75,.5,1.36,dark,0,.66,0,.1);
  const optic=group(reader,0,2.00,0);
  box(optic,2.84,2.55,1.18,enamel,0,0,-.21,.23);
  for(const x of [-1.25,1.25]){
    for(const y of [-1.05,1.05]) bolt(optic,x,y,.395);
  }
  for(let i=0;i<12;i++) box(optic,.052,1.78,.95,satin,-1.426,-.08,-.69+i*.076,.012).scale.z=.055;
  label(reader,"SENTINEL / OPTICS","EVIDENCE READER    001",1.25,.31,0,.65,.70);
  const barrels=[0,1,2].map((i)=>{
    const part=group(optic),r=1.22-i*.095;
    drum(part,r,.40,i===1?satin:dark);
    ribs(part,72,r,.29,0,i===1?alloy:enamel);
    ring(part,r-.035,.035,alloy,.20);
    ring(part,r-.09,.028,i===1?orange:brass,.21);
    return part;
  });
  const iris=group(barrels[2],0,0,.22);
  drum(iris,.91,.07,rubber);
  // Swept overlapping leaves form an actual mechanical aperture.
  const blade=new THREE.Shape();
  blade.moveTo(.22,-.1);blade.quadraticCurveTo(.48,-.47,.81,-.35);
  blade.quadraticCurveTo(.92,-.08,.79,.27);blade.quadraticCurveTo(.43,.04,.22,.13);blade.closePath();
  const leaves=Array.from({length:12},(_,i)=>{
    const pivot=group(iris,0,0,.045+i*.0013);pivot.rotation.z=i*tau/12;
    const leaf=mesh(pivot,geometry("iris leaf",()=>new THREE.ExtrudeGeometry(blade,{depth:.012,bevelEnabled:false,curveSegments:12})),i%2?enamel:satin);
    return leaf;
  });
  drum(iris,.255,.04,glass,0,0,.044);ring(iris,.27,.024,brass,.06);
  const lens=mesh(iris,new THREE.SphereGeometry(.249,48,24),glass,0,0,.064);
  lens.scale.z=.42;
  // Printed witness marks rotate with the barrel and remain readable close up.
  const dialCanvas=document.createElement("canvas");dialCanvas.width=dialCanvas.height=768;
  const dial=dialCanvas.getContext("2d")!;dial.translate(384,384);
  dial.strokeStyle="#eee9d4";dial.fillStyle="#e9ddbb";dial.textAlign="center";dial.font="13px monospace";
  for(let n=0;n<120;n++){
    dial.save();dial.rotate(n*tau/120);dial.lineWidth=n%5===0?2.1:1;
    dial.beginPath();dial.moveTo(0,-303);dial.lineTo(0,n%5===0?-319:-310);dial.stroke();
    if(n%10===0)dial.fillText(String(n*3).padStart(3,"0"),0,-327);
    dial.restore();
  }
  const dialMap=new THREE.CanvasTexture(dialCanvas);dialMap.colorSpace=THREE.SRGBColorSpace;textures.push(dialMap);
  mesh(iris,new THREE.PlaneGeometry(1.98,1.98),new THREE.MeshBasicMaterial({map:dialMap,transparent:true,depthWrite:false}),0,0,.105);
  ring(iris,.88,.035,dark,.09);
  for(let i=0;i<8;i++){const a=i*tau/8; bolt(iris,Math.sin(a)*.948,Math.cos(a)*.948,.015);}
  const frame=group(reader,0,2,0);
  label(frame,"EVT-042","RAW SOURCE   /   ATLAS-07",1.38,.36,0,0,.041);
  box(frame,1.51,.47,.065,dark);
  const compare=bench(11,4.5);
  box(compare,3.9,.24,1.18,dark,0,.57,.15);
  const samples=[-1,1].map((side,i)=>{
    const sample=group(compare,side*1.12,1.45,0);
    box(sample,1.52,1.98,.49,enamel,0,0,0,.12);
    box(sample,1.35,1.73,.055,satin,0,0,.253,.07);
    const spool=group(sample,0,.26,.29);
    drum(spool,.56,.16,dark);ring(spool,.49,.045,alloy,.09);
    for(let j=0;j<5;j++){ring(spool,.39-j*.056,.012,j===0?orange:satin,.10);}
    drum(spool,.1,.17,brass,0,0,.06);
    label(sample,i?"EVT-043":"EVT-042",i?"09:43   J.LEE":"09:41   SVC-BUILD",1.1,.30,0,-.52,.286);
    for(const x of [-.62,.62])bolt(sample,x,.79,.293);
    return sample;
  });
  const cableCurve=new THREE.CatmullRomCurve3([new THREE.Vector3(-1.13,.67,.36),new THREE.Vector3(-.68,.68,1.02),new THREE.Vector3(0,.56,1.15),new THREE.Vector3(.74,.59,.87),new THREE.Vector3(1.11,.67,.36)]);
  mesh(compare,new THREE.TubeGeometry(cableCurve,48,.032,8,false),brass);
  const pulse=mesh(compare,new THREE.SphereGeometry(.067,14,10),orange);
  const cabinet=bench(22,3.94);
  box(cabinet,3.18,2.40,1.51,enamel,0,1.66,-.2,.13);
  for(let i=0;i<3;i++){
    const y=.91+i*.73;
    box(cabinet,2.90,.68,.12,rubber,0,y,.57,.045);
    if(i===1) continue;
    box(cabinet,2.77,.56,.14,satin,0,y,.65,.045);
    box(cabinet,.94,.09,.18,dark,.44,y,.78);
    label(cabinet,i?"INV-019":"INV-017","ARCHIVE",.70,.18,-.76,y,.724);
  }
  const drawer=group(cabinet,0,1.64,0);
  box(drawer,2.77,.55,.15,satin,0,0,.67);
  box(drawer,2.63,.08,1.38,dark,0,-.21,-.06);
  for(const x of [-1.27,1.27])box(drawer,.06,.44,1.34,enamel,x,-.02,-.04);
  const file=group(drawer,0,.2,.14);
  for(let i=0;i<4;i++)box(file,2.33,.69,.032,i?alloy:brass,0,i*.04,-i*.15,.014).rotation.x=-.14;
  label(drawer,"INV-018","ATLAS ENDPOINT",1.06,.25,-.54,0,.75);
  box(drawer,.82,.12,.20,dark,.64,.03,.80);

  // The entrance sits in front of the reader, on the same floor as the archive.
  const entrance = group(scene, 0, 0, 26);
  const openingRadius = 2.3;
  const springLine = 2.25;
  function archBand(radius: number, thickness: number, depth: number, z: number, material: THREE.Material) {
    const outer = radius + thickness;
    const shape = new THREE.Shape();
    shape.moveTo(-outer, 0);
    shape.lineTo(-outer, springLine);
    shape.absarc(0, springLine, outer, Math.PI, 0, true);
    shape.lineTo(outer, 0);
    shape.lineTo(radius, 0);
    shape.lineTo(radius, springLine);
    shape.absarc(0, springLine, radius, 0, Math.PI, false);
    shape.lineTo(-radius, 0);
    shape.closePath();
    const crossSection = geometry(`entrance arch/${radius}/${thickness}/${depth}`, () =>
      new THREE.ExtrudeGeometry(shape, { depth, curveSegments: 56, bevelEnabled: false }));
    return mesh(entrance, crossSection, material, 0, 0, z);
  }
  archBand(openingRadius, .83, 1.35, -.95, enamel);
  archBand(2.99, .13, .14, .40, satin);
  archBand(2.55, .035, .09, .41, brass);
  archBand(openingRadius, .09, .16, .41, alloy);
  for (let i = 1; i <= 5; i++) {
    archBand(openingRadius + .11, .27, .18, -1.0 - i * .55, i % 2 ? dark : enamel);
  }

  const gateLight = new THREE.MeshBasicMaterial({ color: 0xffc48a });
  const leavesAtEntrance = [-1, 1].map(side => {
    const leaf = group(entrance);
    const shape = new THREE.Shape();
    shape.moveTo(0, 0);
    shape.lineTo(side * openingRadius, 0);
    shape.lineTo(side * openingRadius, springLine);
    shape.absarc(0, springLine, openingRadius, side === 1 ? 0 : Math.PI, Math.PI / 2, side === -1);
    shape.closePath();
    mesh(leaf, new THREE.ExtrudeGeometry(shape, { depth: .24, bevelEnabled: false, curveSegments: 48 }), dark);
    // Each engraved semicircle stays attached to its respective door.
    for (const radius of [.86, .91, 1.32, 1.39, 1.75, 1.79]) {
      const arc = mesh(leaf, geometry(`gate engraving/${radius}`, () =>
        new THREE.TorusGeometry(radius, radius === 1.39 ? .024 : .009, 8, 72, Math.PI)),
        radius === 1.39 ? brass : satin, 0, springLine, .254);
      arc.rotation.z = side === 1 ? -Math.PI / 2 : Math.PI / 2;
    }
    box(leaf, .024, 4.46, .027, gateLight, side*.014, 2.23, .25, .003);
    for (let i = 0; i < 9; i++) {
      box(leaf, .028, .34, .035, satin, side * (.27 + i * .198), .42, .255, .004);
    }
    return leaf;
  });
  for (const side of [-1,1]) {
    box(entrance, 1.6, 2.9, 2.16, enamel, side * 3.54, 1.45, -.64);
    for (let i = 0; i < 9; i++) {
      box(entrance, .072, 2.71, .22, dark, side * (2.90 + i * .159), 1.36, .43, .01);
    }
    box(entrance, 1.69, .09, 2.22, satin, side * 3.54, 2.9, -.64);
  }
  for (let i = 0; i < 3; i++) {
    box(entrance, 9.4 - i * .30, .065, 4.6 - .55 * i, i===2 ? enamel : dark,
      0, .035 + .055*i, -.27, .02);
  }
  const gateMarks = new THREE.InstancedMesh(
    new THREE.BoxGeometry(.024, .135, .030), brass, 65);
  for (let i = 0; i < gateMarks.count; i++) {
    const a = i * Math.PI / (gateMarks.count - 1);
    stamp.position.set(2.78 * Math.cos(a), springLine + 2.78 * Math.sin(a), .424);
    stamp.rotation.set(0,0,a - Math.PI / 2);
    stamp.scale.set(1, i % 8 === 0 ? 1.75 : 1, 1);
    stamp.updateMatrix(); gateMarks.setMatrixAt(i, stamp.matrix);
  }
  entrance.add(gateMarks);
  const dialPointer = group(entrance, 0, springLine, .46);
  box(dialPointer, .055, .24, .06, gateLight, 0, 2.79, 0, .012);

  // Draw the architectural edges first, then develop the metal surface upward.
  // Only the entrance materials share this plane; the reader uses its own materials.
  const developingPlane = new THREE.Plane(new THREE.Vector3(0,-1,0), 7);
  const entranceMaterials = new Map<THREE.Material, THREE.Material>();
  const edgeCache = new Map<THREE.BufferGeometry, THREE.EdgesGeometry>();
  const strokes: number[] = [];
  entrance.updateWorldMatrix(true,true);
  const localSpace = entrance.matrixWorld.clone().invert();
  const transform = new THREE.Matrix4();
  const vertex = new THREE.Vector3();
  entrance.traverse(part => {
    if (!(part instanceof THREE.Mesh) || Array.isArray(part.material)) return;
    const original: THREE.Material = part.material;
    let clipped = entranceMaterials.get(original);
    if (!clipped) {
      clipped = original.clone();
      clipped.clippingPlanes = [developingPlane];
      entranceMaterials.set(original,clipped);
    }
    part.material = clipped;
    if (part instanceof THREE.InstancedMesh) return;
    let edges = edgeCache.get(part.geometry);
    if (!edges) {
      edges = new THREE.EdgesGeometry(part.geometry, 30);
      edgeCache.set(part.geometry,edges);
    }
    transform.multiplyMatrices(localSpace,part.matrixWorld);
    const position = edges.attributes.position;
    for (let i=0; i<position.count; i++) {
      vertex.fromBufferAttribute(position,i).applyMatrix4(transform);
      strokes.push(vertex.x,vertex.y,vertex.z);
    }
  });
  edgeCache.forEach(edge => edge.dispose());
  const drawing = new THREE.BufferGeometry();
  drawing.setAttribute("position",new THREE.Float32BufferAttribute(strokes,3));
  const drawingInk = new THREE.ShaderMaterial({
    uniforms:{height:{value:0}},
    vertexShader:`
      varying float elevation;
      void main(){
        elevation=position.y;
        gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0);
      }`,
    fragmentShader:`
      uniform float height;
      varying float elevation;
      void main(){
        float ahead=elevation-height;
        float front=exp(-abs(ahead)*5.0);
        float alpha=smoothstep(-.1,.12,ahead)*.52+front*.46;
        gl_FragColor=vec4(mix(vec3(.65,.72,.69),vec3(.99,.72,.47),front),alpha);
      }`,
    transparent:true, depthWrite:false
  });
  const blueprint=new THREE.LineSegments(drawing,drawingInk);
  blueprint.position.z=.006;
  entrance.add(blueprint);

  function pose(progress:number,time:number,reveal:number) {
    const p = Math.max(0, progress);
    entrance.visible = progress < 0;
    if (entrance.visible) {
      developingPlane.constant = -.05 + reveal * 6.0;
      blueprint.visible = reveal < 1;
      drawingInk.uniforms.height.value = developingPlane.constant;
      const travel = progress + 1;
      const unlock = smooth(travel, 0, .64);
      const gap = .085 + 2.68 * unlock;
      const calibration = 1 - Math.exp(-time * 1.6);
      dialPointer.rotation.z = -.82 + calibration * .82 + unlock * .95;
      leavesAtEntrance[0].position.x = -gap;
      leavesAtEntrance[1].position.x = gap;
    }
    packets.forEach((packet,i)=>packet.position.copy(track.getPointAt((i*.2+time*.028+p*.095)%1)));
    const open=smooth(p,0,1)*(1-smooth(p,1.08,1.87));
    barrels.forEach((part,i)=>{part.position.z=.48+i*.27+open*(i+1)*.48;part.rotation.z=open*i*.36;});
    leaves.forEach((leaf)=>{leaf.rotation.z=.09*Math.sin(time*.7)+open*.21;});
    frame.position.set(1.68*open,2-.90*open,.1+1.65*open);
    samples.forEach((sample,i)=>{sample.rotation.y=(i?-.16:.16)*(1+smooth(p,1,2));});
    pulse.position.copy(cableCurve.getPointAt((time*.21+p*.21)%1));
    drawer.position.z=.1+1.21*smooth(p,2.13,2.81)-.57*smooth(p,2.81,3);
    file.position.y=.20+.37*smooth(p,2.55,3);
  }
  function dispose(){
    const usedMaterials=new Set<THREE.Material>(),usedGeometry=new Set<THREE.BufferGeometry>();
    scene.traverse(obj=>{const m=obj as THREE.Mesh;if(m.geometry)usedGeometry.add(m.geometry);
      if(m.material) (Array.isArray(m.material)?m.material:[m.material]).forEach(v=>usedMaterials.add(v));});
    usedGeometry.forEach(g=>g.dispose());usedMaterials.forEach(m=>m.dispose());
    entranceMaterials.forEach((_, original) => { if (!usedMaterials.has(original)) original.dispose(); });
    textures.forEach(t=>t.dispose());reflections.dispose();
  }
  return {scene,pose,dispose};
}

