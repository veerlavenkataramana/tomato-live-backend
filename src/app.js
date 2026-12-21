const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const app = express();
app.use(express.json());

const SECRET = 'tomato-secret';
let users = [], orders = [], riders = [];
let id = 1;

// M1 - Register
app.post('/api/auth/register', async (req,res)=>{
  const {name,email,password,role} = req.body;
  const hash = await bcrypt.hash(password,10);
  const user = {id: String(id++), name, email, password: hash, role: role||'customer'};
  users.push(user);
  const token = jwt.sign({id:user.id, role:user.role}, SECRET);
  res.json({token, user:{id:user.id, name, email, role:user.role}});
});

// M1 - Login
app.post('/api/auth/login', async (req,res)=>{
  const {email,password} = req.body;
  const user = users.find(u=>u.email===email);
  if(!user) return res.status(401).json({error:'User not found'});
  const ok = await bcrypt.compare(password, user.password);
  if(!ok) return res.status(401).json({error:'Wrong password'});
  const token = jwt.sign({id:user.id, role:user.role}, SECRET);
  res.json({token, user:{id:user.id, name:user.name, email, role:user.role}});
});

// Auth Middleware
function auth(req,res,next){
  const h = req.headers.authorization;
  if(!h) return res.status(401).json({error:'No token'});
  try{ req.user = jwt.verify(h.split(' ')[1], SECRET); next(); }
  catch(e){ return res.status(401).json({error:'Invalid token'}); }
}

// M2 - Create Order
app.post('/api/orders', auth, (req,res)=>{
  const order = {
    id: String(id++),
    customerId: req.user.id,
    items: req.body.items||[],
    status: 'PLACED',
    createdAt: new Date().toISOString(),
    idempotencyKey: req.headers['idempotency-key']||null
  };
  orders.push(order);
  res.status(201).json(order);
});

// M2 - Update Status
app.post('/api/orders/:id/status', auth, (req,res)=>{
  const order = orders.find(o=>o.id===req.params.id);
  if(!order) return res.status(404).json({error:'Order not found'});
  const allowed = {
    PLACED:['ACCEPTED'],
    ACCEPTED:['READY'],
    READY:['PICKED_UP'],
    PICKED_UP:['DELIVERED'],
    DELIVERED:[]
  };
  if(!allowed[order.status].includes(req.body.status)){
    return res.status(400).json({error:'Invalid transition from '+order.status+' to '+req.body.status});
  }
  order.status = req.body.status;
  res.json(order);
});

app.get('/', (req,res)=>res.json({message:'Tomato Live Backend Running!'}));

app.listen(5000, ()=>console.log('Server running on 5000'));