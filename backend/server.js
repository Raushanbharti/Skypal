require('dotenv').config();
const express=require('express'),mongoose=require('mongoose'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),
 Razorpay=require('razorpay'),crypto=require('crypto'),cors=require('cors'),limit=require('express-rate-limit');
const E=process.env;
for(const k of ['MONGO_URI','JWT_SECRET','RAZORPAY_KEY_ID','RAZORPAY_KEY_SECRET','ADMIN_EMAIL','ADMIN_PASSWORD','FRONTEND_URL'])
  if(!E[k]) throw new Error('Missing env variable '+k);
const rzp=new Razorpay({key_id:E.RAZORPAY_KEY_ID,key_secret:E.RAZORPAY_KEY_SECRET});

const model=(n,s,o)=>mongoose.model(n,new mongoose.Schema(s,o));
const User=model('User',{name:String,email:{type:String,unique:true},pass:String,role:{type:String,default:'user'},cart:{type:Object,default:{}},wish:[Number]},{minimize:false});
const Product=model('Product',{id:{type:Number,unique:true},name:{type:String,required:true},cat:{type:String,required:true},price:{type:Number,min:1,required:true},mrp:{type:Number,min:1,required:true},rate:{type:Number,default:4},icon:{type:String,default:'📦'},stock:{type:Number,default:10}},{id:false});
const Order=model('Order',{user:String,items:[{_id:false,id:Number,name:String,icon:String,price:Number,qty:Number}],total:Number,method:String,addr:String,status:String,paid:{type:Boolean,default:false},rzpId:String,paymentId:String},{timestamps:true});

const app=express();
app.set('trust proxy',1);
app.use(cors({origin:E.FRONTEND_URL.replace(/\/$/,'')}));
const wrap=f=>(q,r,n)=>f(q,r,n).catch(n);
const fail=(r,m,c=400)=>r.status(c).json({error:m});
const hmac=(data,key)=>crypto.createHmac('sha256',key).update(data).digest('hex');
const same=(a,b)=>a.length===b.length&&crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b));
const move=(o,sign)=>Promise.all(o.items.map(i=>Product.updateOne({id:i.id},{$inc:{stock:sign*i.qty}})));
// Atomic, so verify and webhook can't both count one payment
async function markPaid(rzpId,paymentId){
  const o=await Order.findOneAndUpdate({rzpId,status:'Pending payment'},{status:'Ordered',paid:true,paymentId},{new:true});
  if(o) await move(o,-1);
}

// Webhook needs the raw body, so it comes before express.json()
app.post('/api/webhook',express.raw({type:'*/*'}),wrap(async(q,r)=>{
  if(!E.RAZORPAY_WEBHOOK_SECRET||!same(hmac(q.body,E.RAZORPAY_WEBHOOK_SECRET),String(q.get('x-razorpay-signature')))) return fail(r,'Bad signature');
  const b=JSON.parse(q.body);
  if(b.event==='payment.captured') await markPaid(b.payload.payment.entity.order_id,b.payload.payment.entity.id);
  r.json({ok:true});
}));
app.use(express.json({limit:'20kb'}));

const auth=wrap(async(q,r,next)=>{
  try{q.user=await User.findById(jwt.verify((q.get('authorization')||'').slice(7),E.JWT_SECRET).uid)}catch{}
  q.user?next():fail(r,'Please log in',401);
});
const admin=[auth,(q,r,n)=>q.user.role==='admin'?n():fail(r,'Admins only',403)];
const session=u=>({token:jwt.sign({uid:u.id},E.JWT_SECRET,{expiresIn:'7d'}),user:{name:u.name,email:u.email,role:u.role},cart:u.cart,wish:u.wish});

app.use(['/api/login','/api/register'],limit({windowMs:15*60e3,max:20}));
app.post('/api/register',wrap(async(q,r)=>{
  const name=String(q.body.name||'').trim(),email=String(q.body.email||'').toLowerCase(),password=String(q.body.password||'');
  if(!name||!email.includes('@')||password.length<8) return fail(r,'Enter a name, a valid email and 8+ character password');
  if(await User.exists({email})) return fail(r,'Account exists. Log in instead');
  r.json(session(await User.create({name,email,pass:await bcrypt.hash(password,10)})));
}));
app.post('/api/login',wrap(async(q,r)=>{
  const u=await User.findOne({email:String(q.body.email||'').toLowerCase()});
  if(!u||!await bcrypt.compare(String(q.body.password||''),u.pass)) return fail(r,'Wrong email or password',401);
  r.json(session(u));
}));
app.put('/api/me',auth,wrap(async(q,r)=>{
  if(q.body.cart) q.user.cart=q.body.cart;
  if(q.body.wish) q.user.wish=q.body.wish;
  await q.user.save();r.json({ok:true});
}));
app.get('/api/products',wrap(async(q,r)=>r.json(await Product.find().select('-_id -__v'))));

app.post('/api/orders',auth,wrap(async(q,r)=>{
  const {items={},addr,method,coupon}=q.body;
  if(!addr||!['COD','Online'].includes(method)) return fail(r,'Missing address or payment method');
  const list=[];
  for(const [id,n] of Object.entries(items)){
    const qty=Number(n),p=await Product.findOne({id:Number(id)||0});
    if(!p||!Number.isInteger(qty)||qty<1||qty>10) return fail(r,'Invalid cart');
    if(p.stock<qty) return fail(r,p.name+' is out of stock');
    list.push({id:p.id,name:p.name,icon:p.icon,price:p.price,qty});
  }
  if(!list.length) return fail(r,'Cart is empty');
  // Prices are always calculated here, never trusted from the browser
  const sub=list.reduce((s,i)=>s+i.price*i.qty,0),disc=coupon==='SKY10'?Math.min(Math.round(sub*.1),1000):0,total=sub-disc+(sub<500?49:0);
  const data={user:q.user.email,items:list,total,method,addr:String(addr).slice(0,300)};
  if(method==='COD'){const o=await Order.create({...data,status:'Ordered'});await move(o,-1);return r.json({done:true})}
  const z=await rzp.orders.create({amount:total*100,currency:'INR'});
  await Order.create({...data,status:'Pending payment',rzpId:z.id});
  r.json({key:E.RAZORPAY_KEY_ID,order_id:z.id,amount:z.amount});
}));
app.post('/api/verify',auth,wrap(async(q,r)=>{
  const {razorpay_order_id:o,razorpay_payment_id:p,razorpay_signature:s}=q.body;
  if(!same(hmac(o+'|'+p,E.RAZORPAY_KEY_SECRET),String(s))) return fail(r,'Payment verification failed');
  await markPaid(String(o),String(p));r.json({ok:true});
}));
app.get('/api/orders',auth,wrap(async(q,r)=>r.json(await Order.find({user:q.user.email}).sort('-createdAt'))));
app.post('/api/orders/:id/cancel',auth,wrap(async(q,r)=>{
  const o=await Order.findOneAndUpdate({_id:q.params.id,user:q.user.email,status:{$in:['Ordered','Packed']}},{status:'Cancelled'});
  if(!o) return fail(r,'This order cannot be cancelled');
  await move(o,1);r.json({ok:true});
}));

app.get('/api/admin/orders',admin,wrap(async(q,r)=>r.json(await Order.find().sort('-createdAt').limit(200))));
app.patch('/api/admin/orders/:id',admin,wrap(async(q,r)=>{
  if(!['Ordered','Packed','Shipped','Delivered'].includes(q.body.status)) return fail(r,'Bad status');
  await Order.updateOne({_id:q.params.id,status:{$nin:['Cancelled','Pending payment']}},{status:q.body.status});r.json({ok:true});
}));
app.post('/api/admin/products',admin,wrap(async(q,r)=>{
  const id=Number(q.body.id)||Date.now();
  await Product.findOneAndUpdate({id},{...q.body,id},{upsert:true,runValidators:true});r.json({ok:true});
}));
app.delete('/api/admin/products/:id',admin,wrap(async(q,r)=>{await Product.deleteOne({id:Number(q.params.id)});r.json({ok:true})}));
app.use((e,q,r,n)=>{console.error(e);fail(r,'Something went wrong',500)});

mongoose.connect(E.MONGO_URI).then(async()=>{
  const email=E.ADMIN_EMAIL.toLowerCase();
  await User.updateOne({email},{name:'Admin',role:'admin',pass:await bcrypt.hash(E.ADMIN_PASSWORD,10)},{upsert:true});
  if(!await Product.countDocuments()) await Product.insertMany(require('./seed.json'));
  app.listen(E.PORT||5000,()=>console.log('Skypal API running'));
});
