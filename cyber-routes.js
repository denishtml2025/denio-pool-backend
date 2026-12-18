
const express = require("express");
const multer = require("multer");
const crypto = require("crypto");
const { promisify } = require("util");

const scrypt = promisify(crypto.scrypt);
const router = express.Router();

/* SERVICES AND SERVER-SIDE PRICES */
const SERVICES = [
  {key:"document_typing",title:"Document Typing",price:100},
  {key:"cv_writing",title:"CV Writing and Formatting",price:300},
  {key:"cv_template",title:"CV Template",price:50},
  {key:"cover_letter_template",title:"Cover Letter Template",price:30},
  {key:"pdf_conversion",title:"PDF Conversion and Formatting",price:100},
  {key:"kra_assistance",title:"KRA Assistance",price:150},
  {key:"ecitizen_assistance",title:"eCitizen Assistance",price:200},
  {key:"good_conduct",title:"Good Conduct Assistance",price:200},
  {key:"ntsa_assistance",title:"NTSA Assistance",price:150},
  {key:"passport_application",title:"Passport Application Assistance",price:300},
  {key:"helb_assistance",title:"HELB Assistance",price:150},
  {key:"kuccps_assistance",title:"KUCCPS Assistance",price:150},
  {key:"university_application",title:"University Application",price:200},
  {key:"scholarship_application",title:"Scholarship Application",price:200},
  {key:"job_application",title:"Job Application Assistance",price:150},
  {key:"cover_letter",title:"Cover Letter Preparation",price:150},
  {key:"poster_design",title:"Poster Design",price:300},
  {key:"business_card",title:"Business Card Design",price:200},
  {key:"logo_design",title:"Logo Design",price:500},
  {key:"email_assistance",title:"Email Assistance",price:100}
];

const PAYHERO_BASE = "https://backend.payhero.co.ke/api/v2";

/* DATABASE INITIALIZATION */
router.init = async function(pool) {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_customers (
      id UUID PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      phone VARCHAR(16) UNIQUE NOT NULL,
      email VARCHAR(180),
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cyber_orders (
      id UUID PRIMARY KEY,
      tracking_token VARCHAR(100) UNIQUE NOT NULL,
      customer_id UUID REFERENCES cyber_customers(id),
      customer_name VARCHAR(120) NOT NULL,
      phone VARCHAR(16) NOT NULL,
      email VARCHAR(180),
      service_key VARCHAR(80) NOT NULL,
      service_title VARCHAR(180) NOT NULL,
      amount INTEGER NOT NULL,
      instructions TEXT,
      file_name TEXT,
      file_type TEXT,
      file_data BYTEA,
      external_reference VARCHAR(120) UNIQUE NOT NULL,
      payhero_reference TEXT,
      mpesa_receipt TEXT,
      payment_status VARCHAR(30) NOT NULL DEFAULT 'PENDING',
      order_status VARCHAR(30) NOT NULL DEFAULT 'AWAITING_PAYMENT',
      admin_note TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS cyber_orders_phone_idx
    ON cyber_orders(phone)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS cyber_orders_created_idx
    ON cyber_orders(created_at DESC)
  `);
};

/* HELPERS */
function safeEqual(a,b) {
  const x=Buffer.from(String(a||""));
  const y=Buffer.from(String(b||""));
  return x.length===y.length && crypto.timingSafeEqual(x,y);
}

function normalizePhone(value) {
  let phone=String(value||"").replace(/[\s-]/g,"");
  if(phone.startsWith("+254")) phone=phone.slice(1);
  if(phone.startsWith("254")) phone="0"+phone.slice(3);
  if(/^7\d{8}$/.test(phone)||/^1\d{8}$/.test(phone)) phone="0"+phone;
  return /^0[17]\d{8}$/.test(phone)?phone:null;
}

function tokenSecret() {
  const secret=process.env.CYBER_TOKEN_SECRET;
  if(!secret) throw new Error("CYBER_TOKEN_SECRET is missing.");
  return secret;
}

function createToken(customer) {
  const payload=Buffer.from(JSON.stringify({
    id:customer.id,
    expires:Date.now()+7*24*60*60*1000
  })).toString("base64url");

  const signature=crypto.createHmac("sha256",tokenSecret())
    .update(payload).digest("base64url");

  return payload+"."+signature;
}

function authenticate(req,res,next) {
  try {
    const header=req.headers.authorization||"";
    const token=header.startsWith("Bearer ")?header.slice(7):"";
    const parts=token.split(".");

    if(parts.length!==2) {
      return res.status(401).json({message:"Please log in first."});
    }

    const expected=crypto.createHmac("sha256",tokenSecret())
      .update(parts[0]).digest("base64url");

    if(!safeEqual(expected,parts[1])) {
      return res.status(401).json({message:"Invalid login session."});
    }

    const data=JSON.parse(Buffer.from(parts[0],"base64url").toString());

    if(data.expires<Date.now()) {
      return res.status(401).json({message:"Your session has expired. Log in again."});
    }

    req.customerId=data.id;
    next();
  } catch(error) {
    return res.status(401).json({message:"Authentication failed."});
  }
}

function getService(key) {
  return SERVICES.find(service=>service.key===key);
}

function payheroHeaders() {
  if(!process.env.PAYHERO_BASIC_TOKEN) {
    throw new Error("PayHero credentials are not configured.");
  }

  return {
    Authorization:"Basic "+process.env.PAYHERO_BASIC_TOKEN,
    "Content-Type":"application/json"
  };
}

/* FILE UPLOAD */
const upload=multer({
  storage:multer.memoryStorage(),
  limits:{fileSize:5*1024*1024},
  fileFilter:(req,file,cb)=>{
    const allowed={
      ".pdf":["application/pdf"],
      ".doc":["application/msword"],
      ".docx":["application/vnd.openxmlformats-officedocument.wordprocessingml.document"],
      ".jpg":["image/jpeg"],
      ".jpeg":["image/jpeg"],
      ".png":["image/png"]
    };

    const ext=require("path").extname(file.originalname).toLowerCase();
    const valid=allowed[ext]&&allowed[ext].includes(file.mimetype);

    if(valid) return cb(null,true);
    cb(new Error("Only PDF, DOC, DOCX, JPG and PNG files are allowed."));
  }
});

/* PAYMENT VERIFICATION */
async function verifyCyberPayment(pool,axios,order) {
  if(!order.payhero_reference) return order;

  const response=await axios.get(
    PAYHERO_BASE+"/transaction-status?reference="+
    encodeURIComponent(order.payhero_reference),
    {headers:payheroHeaders(),timeout:15000}
  );

  const result=response.data||{};
  const status=String(result.status||"").toUpperCase();

  if(status==="SUCCESS") {
    const paidPhone=normalizePhone(
      result.phone_number||result.phone||""
    );
    const paidAmount=Number(result.amount);

    if(paidPhone!==order.phone||paidAmount!==Number(order.amount)) {
      throw new Error("Payment details do not match this order.");
    }

    await pool.query(`
      UPDATE cyber_orders
      SET payment_status='SUCCESS',
          order_status='RECEIVED',
          mpesa_receipt=$2,
          updated_at=NOW()
      WHERE id=$1 AND payment_status='PENDING'
    `,[
      order.id,
      result.provider_reference||
      result.third_party_reference||
      result.reference||null
    ]);
  }

  if(status==="FAILED") {
    await pool.query(`
      UPDATE cyber_orders
      SET payment_status='FAILED',
          order_status='PAYMENT_FAILED',
          updated_at=NOW()
      WHERE id=$1 AND payment_status='PENDING'
    `,[order.id]);
  }

  const updated=await pool.query(
    "SELECT * FROM cyber_orders WHERE id=$1",
    [order.id]
  );

  return updated.rows[0]||order;
}

/* PUBLIC SERVICE CATALOGUE */
router.get("/services",(req,res)=>{
  res.json({services:SERVICES});
});

/* CUSTOMER REGISTRATION */
router.post("/register",async(req,res)=>{
  const {pool}=req.app.locals.cyber;

  try {
    const name=String(req.body.name||"").trim();
    const phone=normalizePhone(req.body.phone);
    const email=String(req.body.email||"").trim().toLowerCase();
    const password=String(req.body.password||"");

    if(!name||!phone||password.length<8) {
      return res.status(400).json({
        message:"Enter your name, a valid phone number and a password of at least 8 characters."
      });
    }

    const salt=crypto.randomBytes(16).toString("hex");
    const hash=await scrypt(password,salt,64);
    const passwordHash=salt+":"+hash.toString("hex");
    const id=crypto.randomUUID();

    await pool.query(`
      INSERT INTO cyber_customers
      (id,name,phone,email,password_hash)
      VALUES($1,$2,$3,$4,$5)
    `,[id,name,phone,email||null,passwordHash]);

    res.status(201).json({
      success:true,
      message:"Account created successfully. Please log in."
    });

  } catch(error) {
    if(error.code==="23505") {
      return res.status(409).json({message:"This phone number is already registered."});
    }
    console.error("Registration:",error.message);
    res.status(500).json({message:"Registration failed."});
  }
});

/* CUSTOMER LOGIN */
router.post("/login",async(req,res)=>{
  const {pool}=req.app.locals.cyber;

  try {
    const phone=normalizePhone(req.body.phone);
    const password=String(req.body.password||"");

    if(!phone||!password) {
      return res.status(400).json({message:"Enter your phone number and password."});
    }

    const result=await pool.query(
      "SELECT * FROM cyber_customers WHERE phone=$1",
      [phone]
    );

    if(!result.rowCount) {
      return res.status(401).json({message:"Incorrect phone number or password."});
    }

    const customer=result.rows[0];
    const [salt,stored]=customer.password_hash.split(":");
    const hash=await scrypt(password,salt,64);

    if(!safeEqual(hash.toString("hex"),stored)) {
      return res.status(401).json({message:"Incorrect phone number or password."});
    }

    res.json({
      success:true,
      token:createToken(customer),
      customer:{
        id:customer.id,
        name:customer.name,
        phone:customer.phone,
        email:customer.email
      }
    });

  } catch(error) {
    console.error("Login:",error.message);
    res.status(500).json({message:"Login failed."});
  }
});

/* CREATE ORDER AND REQUEST M-PESA PAYMENT */
router.post("/orders",upload.single("document"),async(req,res)=>{
  const {pool,axios,normalizePhone}=req.app.locals.cyber;

  try {
    if(!process.env.PAYHERO_CHANNEL_ID||
       !process.env.BASE_URL||
       !process.env.PAYHERO_CALLBACK_SECRET) {
      return res.status(503).json({
        message:"Payment service is not fully configured."
      });
    }

    const service=getService(req.body.serviceId);
    if(!service) {
      return res.status(400).json({message:"Invalid service selected."});
    }

    const name=String(req.body.name||"").trim().slice(0,120);
    const phone=normalizePhone(req.body.phone);
    const email=String(req.body.email||"").trim().slice(0,180);
    const instructions=String(req.body.instructions||"").slice(0,3000);

    if(!name||!phone) {
      return res.status(400).json({message:"Enter your name and valid M-Pesa phone number."});
    }

    let customerId=null;
    const authHeader=req.headers.authorization||"";

    if(authHeader.startsWith("Bearer ")) {
      try {
        const parts=authHeader.slice(7).split(".");
        const data=JSON.parse(Buffer.from(parts[0],"base64url").toString());
        const expected=crypto.createHmac("sha256",tokenSecret())
          .update(parts[0]).digest("base64url");

        if(parts.length===2&&safeEqual(expected,parts[1])&&data.expires>Date.now()) {
          customerId=data.id;
        }
      } catch {}
    }

    const id=crypto.randomUUID();
    const trackingToken=crypto.randomBytes(24).toString("hex");
    const externalReference="DENIO-CYBER-"+id;

    await pool.query(`
      INSERT INTO cyber_orders
      (id,tracking_token,customer_id,customer_name,phone,email,
       service_key,service_title,amount,instructions,file_name,
       file_type,file_data,external_reference)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
    `,[
      id,trackingToken,customerId,name,phone,email||null,
      service.key,service.title,service.price,instructions||null,
      req.file?.originalname||null,
      req.file?.mimetype||null,
      req.file?.buffer||null,
      externalReference
    ]);

    const callbackUrl=
      process.env.BASE_URL.replace(/\/$/,"")+
      "/api/cyber/payhero-callback?key="+
      encodeURIComponent(process.env.PAYHERO_CALLBACK_SECRET);

    let paymentResponse;

    try {
      paymentResponse=await axios.post(PAYHERO_BASE+"/payments",{
        amount:service.price,
        phone_number:phone,
        channel_id:Number(process.env.PAYHERO_CHANNEL_ID),
        provider:"m-pesa",
        external_reference:externalReference,
        customer_name:name,
        callback_url:callbackUrl
      },{
        headers:payheroHeaders(),
        timeout:20000
      });

    } catch(error) {
      await pool.query(`
        UPDATE cyber_orders
        SET payment_status='FAILED',
            order_status='PAYMENT_FAILED',
            updated_at=NOW()
        WHERE id=$1
      `,[id]);

      console.error("PayHero request:",error.response?.data||error.message);

      return res.status(502).json({
        message:error.response?.data?.message||
          error.response?.data?.error||
          "Could not start M-Pesa payment."
      });
    }

    const paymentData=paymentResponse.data||{};

    if(!paymentData.reference) {
      await pool.query(`
        UPDATE cyber_orders
        SET payment_status='FAILED',
            order_status='PAYMENT_FAILED',
            updated_at=NOW()
        WHERE id=$1
      `,[id]);

      return res.status(502).json({
        message:"PayHero did not return a payment reference."
      });
    }

    await pool.query(`
      UPDATE cyber_orders
      SET payhero_reference=$2,updated_at=NOW()
      WHERE id=$1
    `,[id,paymentData.reference]);

    res.status(202).json({
      success:true,
      trackingToken,
      paymentStatus:"PENDING",
      message:"M-Pesa payment request sent. Complete the prompt on your phone."
    });

  } catch(error) {
    console.error("Cyber order:",error.message);
    res.status(500).json({message:"Could not create your order."});
  }
});

/* PAYHERO CALLBACK FOR CYBER ORDERS */
router.post("/payhero-callback",async(req,res)=>{
  const {pool,axios}=req.app.locals.cyber;

  try {
    if(!process.env.PAYHERO_CALLBACK_SECRET||
       !safeEqual(req.query.key,process.env.PAYHERO_CALLBACK_SECRET)) {
      return res.status(401).json({message:"Unauthorized callback."});
    }

    const body=req.body||{};
    const details=body.response||{};
    const externalReference=
      details.User_Reference||
      body.external_reference||
      body.user_reference;

    if(!externalReference) {
      return res.status(400).json({message:"Missing payment reference."});
    }

    const found=await pool.query(
      "SELECT * FROM cyber_orders WHERE external_reference=$1",
      [String(externalReference)]
    );

    if(!found.rowCount) {
      return res.status(404).json({message:"Cyber order not found."});
    }

    const order=found.rows[0];

    if(body.status===true&&order.payhero_reference) {
      await verifyCyberPayment(pool,axios,order);
    } else if(body.status===false) {
      await pool.query(`
        UPDATE cyber_orders
        SET payment_status='FAILED',
            order_status='PAYMENT_FAILED',
            updated_at=NOW()
        WHERE id=$1 AND payment_status='PENDING'
      `,[order.id]);
    }

    res.json({received:true});

  } catch(error) {
    console.error("Cyber callback:",error.message);
    res.status(500).json({message:"Callback processing failed."});
  }
});

/* PUBLIC ORDER TRACKING AND PAYMENT CHECK */
router.get("/orders/:token",async(req,res)=>{
  const {pool,axios}=req.app.locals.cyber;

  try {
    const found=await pool.query(
      "SELECT * FROM cyber_orders WHERE tracking_token=$1",
      [req.params.token]
    );

    if(!found.rowCount) {
      return res.status(404).json({message:"Order not found."});
    }

    let order=found.rows[0];

    if(order.payment_status==="PENDING"&&order.payhero_reference) {
      try {
        order=await verifyCyberPayment(pool,axios,order);
      } catch(error) {
        console.error("Payment verification:",error.message);
      }
    }

    res.json({
      service:order.service_title,
      amount:order.amount,
      paymentStatus:order.payment_status,
      orderStatus:order.order_status,
      adminNote:order.admin_note
    });

  } catch(error) {
    res.status(500).json({message:"Could not retrieve order."});
  }
});

/* CUSTOMER'S OWN ORDERS */
router.get("/my-orders",authenticate,async(req,res)=>{
  const {pool}=req.app.locals.cyber;

  try {
    const result=await pool.query(`
      SELECT service_title AS service,
             payment_status AS "paymentStatus",
             order_status AS "orderStatus",
             created_at
      FROM cyber_orders
      WHERE customer_id=$1
      ORDER BY created_at DESC
    `,[req.customerId]);

    res.json({orders:result.rows});
  } catch(error) {
    res.status(500).json({message:"Could not load your orders."});
  }
});

/* ADMIN AUTHORIZATION */
function requireCyberAdmin(req,res,next) {
  const {validAdminToken,adminPhone}=req.app.locals.cyber;

  if(!validAdminToken||!validAdminToken(req,adminPhone)) {
    return res.status(401).json({message:"Administrator login required."});
  }
  next();
}

/* ADMIN: VIEW ORDERS */
router.get("/admin/orders",requireCyberAdmin,async(req,res)=>{
  const {pool}=req.app.locals.cyber;

  try {
    const result=await pool.query(`
      SELECT id,customer_name,phone,email,service_title,amount,
             instructions,payment_status,order_status,admin_note,
             created_at,file_name
      FROM cyber_orders
      ORDER BY created_at DESC
      LIMIT 200
    `);

    res.json({orders:result.rows});
  } catch(error) {
    res.status(500).json({message:"Could not load orders."});
  }
});

/* ADMIN: UPDATE ORDER AND DELIVERY STATUS */
router.post("/admin/orders/:id/update",requireCyberAdmin,async(req,res)=>{
  const {pool}=req.app.locals.cyber;

  try {
    const status=String(req.body.status||"").toUpperCase();
    const note=String(req.body.note||"").slice(0,2000);

    const allowed=["RECEIVED","IN_PROGRESS","COMPLETED","CANCELLED"];

    if(!allowed.includes(status)) {
      return res.status(400).json({message:"Invalid order status."});
    }

    const found=await pool.query(
      "SELECT payment_status FROM cyber_orders WHERE id=$1",
      [req.params.id]
    );

    if(!found.rowCount) {
      return res.status(404).json({message:"Order not found."});
    }

    if(status!=="RECEIVED"&&found.rows[0].payment_status!=="SUCCESS") {
      return res.status(400).json({
        message:"Only paid orders can be processed or completed."
      });
    }

    await pool.query(`
      UPDATE cyber_orders
      SET order_status=$2,admin_note=$3,updated_at=NOW()
      WHERE id=$1
    `,[req.params.id,status,note||null]);

    res.json({success:true,message:"Order updated successfully."});

  } catch(error) {
    res.status(500).json({message:"Could not update order."});
  }
});

/* ADMIN: DOWNLOAD CUSTOMER DOCUMENT */
router.get("/admin/orders/:id/document",requireCyberAdmin,async(req,res)=>{
  const {pool}=req.app.locals.cyber;

  try {
    const result=await pool.query(`
      SELECT file_name,file_type,file_data,payment_status
      FROM cyber_orders WHERE id=$1
    `,[req.params.id]);

    if(!result.rowCount||!result.rows[0].file_data) {
      return res.status(404).json({message:"Document not found."});
    }

    const file=result.rows[0];

    if(file.payment_status!=="SUCCESS") {
      return res.status(403).json({message:"Order has not been paid."});
    }

    res.setHeader("Content-Type",file.file_type||"application/octet-stream");
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="'+String(file.file_name||"document").replace(/["\r\n]/g,"")+'"'
    );

    res.send(file.file_data);

  } catch(error) {
    res.status(500).json({message:"Could not download document."});
  }
});

module.exports = router;
