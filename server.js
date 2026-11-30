require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const cors = require('cors');
const path = require('path');
const QRCode = require('qrcode');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const server = http.createServer(app);

// 1. ตั้งค่า Trust Proxy เพื่อให้ req.protocol ทำงานถูกต้องทั้งบน Local และ Reverse Proxy/Cloud
app.set('trust proxy', 1);

const JWT_SECRET = process.env.JWT_SECRET || 'smart-boat-noodle-secret-key-2026';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';
const PORT = process.env.PORT || 3000;

const io = new Server(server, {
    cors: { origin: ALLOWED_ORIGIN, methods: ['GET', 'POST', 'PATCH'] }
});

// 2. Security Headers & Rate Limiting
app.use(helmet({
    contentSecurityPolicy: false // ปิด CSP ชั่วคราวเพื่อให้ Tailwind CDN และ Google Fonts โหลดได้
}));
app.use(cors({ origin: ALLOWED_ORIGIN }));
app.use(express.json({ limit: '50kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const apiLimiter = rateLimit({
    windowMs: 1 * 60 * 1000, // 1 นาที
    max: 100, // จำกัด 100 request ต่อนาทีต่อ IP
    message: { error: 'ส่งคำขอถี่เกินไป กรุณารอสักครู่แล้วลองใหม่' }
});

const orderLimiter = rateLimit({
    windowMs: 1 * 60 * 1000,
    max: 20, // จำกัดการสั่งอาหาร/เรียกพนักงาน 20 ครั้งต่อนาที
    message: { error: 'ทำรายการเร็วเกินไป กรุณารอสักครู่' }
});

app.use('/api/', apiLimiter);

// เชื่อมต่อฐานข้อมูล MySQL / TiDB Cloud
const dbHost = process.env.DB_HOST || 'localhost';
const isCloudDB = dbHost !== 'localhost' && dbHost !== '127.0.0.1';
const useSsl = process.env.DB_SSL === 'true' || isCloudDB;

const pool = mysql.createPool({
    host: dbHost,
    port: parseInt(process.env.DB_PORT || (useSsl ? '4000' : '3306'), 10),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'test',
    charset: 'utf8mb4',
    ssl: useSsl
        ? {
              minVersion: 'TLSv1.2',
              rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== 'false'
          }
        : undefined,
    waitForConnections: true,
    connectionLimit: 10
});

// เก็บตะกร้าร่วมกันของแต่ละ Session เพื่อให้เพื่อนร่วมโต๊ะแชร์ตะกร้ากันได้แบบเรียลไทม์
const sharedCarts = new Map();

// ตรวจสอบและสร้างตาราง BILL_HISTORY อัตโนมัติหากยังไม่มี
async function ensureBillHistoryTable() {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS BILL_HISTORY (
                BILLID INT AUTO_INCREMENT PRIMARY KEY,
                SESSIONID INT NOT NULL,
                TABLENO VARCHAR(20) NOT NULL,
                TOTALAMOUNT DECIMAL(10,2) NOT NULL,
                PAYMETHOD VARCHAR(50) NOT NULL,
                ITEMS_SUMMARY TEXT NULL,
                PAIDAT TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);
    } catch (err) {
        console.warn('Could not auto-create BILL_HISTORY:', err.message);
    }
}

// 3. Socket.io Room Isolation (แยกห้องพนักงานกับห้องลูกค้าแต่ละโต๊ะ)
io.on('connection', (socket) => {
    socket.on('join_table', (token) => {
        if (typeof token === 'string' && token.length <= 64) {
            socket.join(`table_${token}`);
        }
    });

    socket.on('join_staff', (jwtToken) => {
        try {
            const decoded = jwt.verify(jwtToken, JWT_SECRET);
            if (decoded && decoded.empId) {
                socket.join('staff_room');
            }
        } catch (err) {
            // Token ไม่ถูกต้อง ไม่อนุญาตให้เข้าห้องพนักงาน
        }
    });
});

// 4. Middleware ตรวจสอบ JWT Token ของพนักงาน (รองรับทุกบัญชีพนักงานที่ล็อกอินผ่าน)
function verifyStaff() {
    return (req, res, next) => {
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'กรุณาเข้าสู่ระบบพนักงานก่อนทำรายการ' });
        }
        const token = authHeader.split(' ')[1];
        try {
            const decoded = jwt.verify(token, JWT_SECRET);
            req.staff = decoded;
            next();
        } catch (err) {
            return res.status(401).json({ error: 'เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่' });
        }
    };
}

// ฟังก์ชันตรวจสอบ Session ของโต๊ะที่ยังเปิดอยู่
async function getValidSession(connOrPool, token) {
    if (!token || typeof token !== 'string') return null;
    const [sessions] = await connOrPool.query(
        `SELECT ts.*, dt.TABLENO 
         FROM TABLE_SESSION ts 
         JOIN DINING_TABLE dt ON ts.TABLEID = dt.TABLEID 
         WHERE ts.SESSION_TOKEN = ? AND ts.ISACTIVE = 1`,
        [token]
    );
    return sessions.length > 0 ? sessions[0] : null;
}

// ================= Route สแกน QR Code ประจำโต๊ะ =================
app.get('/scan/:tableId', async (req, res) => {
    const tableId = parseInt(req.params.tableId, 10);
    if (isNaN(tableId)) return res.status(400).send('รหัสโต๊ะไม่ถูกต้อง');

    try {
        const [sessions] = await pool.query(
            `SELECT SESSION_TOKEN FROM TABLE_SESSION 
             WHERE TABLEID = ? AND ISACTIVE = 1 
             ORDER BY SESSIONID DESC LIMIT 1`,
            [tableId]
        );
        if (sessions.length === 0) {
            return res.send(`
                <div style="font-family:sans-serif;text-align:center;padding:50px;">
                    <h2>⚠️ โต๊ะนี้ยังไม่เปิดให้บริการ</h2>
                    <p>กรุณาติดต่อพนักงานเพื่อเปิดโต๊ะก่อนสแกนสั่งอาหารครับ</p>
                </div>
            `);
        }
        res.redirect(`/?token=${sessions[0].SESSION_TOKEN}`);
    } catch (err) {
        res.status(500).send('เกิดข้อผิดพลาดในระบบ');
    }
});

// ================= API ฝั่งลูกค้า =================
app.get('/api/customer/init/:token', async (req, res) => {
    try {
        const session = await getValidSession(pool, req.params.token);
        if (!session) return res.status(404).json({ error: 'ไม่พบรอบการเปิดโต๊ะ หรือเช็คบิลไปแล้ว' });

        const [categories] = await pool.query('SELECT * FROM CATEGORY');
        const [menuItems] = await pool.query('SELECT * FROM MENU_ITEM');
        const [optionGroups] = await pool.query('SELECT * FROM OPTION_GROUP');
        const [optionChoices] = await pool.query('SELECT * FROM OPTION_CHOICE');
        const [guests] = await pool.query('SELECT * FROM SESSION_GUEST WHERE SESSIONID = ?', [session.SESSIONID]);

        const [orders] = await pool.query('SELECT * FROM ORDERS WHERE SESSIONID = ? ORDER BY ORDERTIME DESC', [session.SESSIONID]);
        for (let ord of orders) {
            const [items] = await pool.query(
                `SELECT oi.*, mi.ITEMNAME, sg.GUESTNAME 
                 FROM ORDER_ITEM oi 
                 JOIN MENU_ITEM mi ON oi.ITEMID = mi.ITEMID 
                 LEFT JOIN SESSION_GUEST sg ON oi.GUESTID = sg.GUESTID
                 WHERE oi.ORDERID = ?`,
                [ord.ORDERID]
            );
            for (let item of items) {
                const [opts] = await pool.query(
                    `SELECT oc.CHOICENAME, oc.EXTRAPRICE FROM ORDER_ITEM_OPTION oio 
                     JOIN OPTION_CHOICE oc ON oio.CHOICEID = oc.CHOICEID WHERE oio.ORDERITEMID = ?`,
                    [item.ORDERITEMID]
                );
                item.options = opts;
            }
            ord.items = items;
        }

        const cart = sharedCarts.get(req.params.token) || [];
        res.json({ session, categories, menuItems, optionGroups, optionChoices, guests, orders, cart });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถโหลดข้อมูลเมนูได้' });
    }
});

// ลงทะเบียนชื่อผู้สั่ง (SESSION_GUEST)
app.post('/api/customer/guest', async (req, res) => {
    const { token, guestName } = req.body;
    const cleanName = typeof guestName === 'string' ? guestName.trim().slice(0, 30) : '';
    if (!cleanName) return res.status(400).json({ error: 'กรุณากรอกชื่อเล่นของคุณ' });

    try {
        const session = await getValidSession(pool, token);
        if (!session) return res.status(404).json({ error: 'ไม่พบรอบโต๊ะ' });

        const [result] = await pool.query(
            'INSERT INTO SESSION_GUEST (SESSIONID, GUESTNAME) VALUES (?, ?)',
            [session.SESSIONID, cleanName]
        );
        const guest = { GUESTID: result.insertId, SESSIONID: session.SESSIONID, GUESTNAME: cleanName };
        io.to(`table_${token}`).emit('guest_joined', guest);
        res.json({ success: true, guest });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถบันทึกชื่อผู้สั่งได้' });
    }
});

// เพิ่มรายการลงตะกร้าร่วมกันทั้งโต๊ะ (Shared Cart)
app.post('/api/customer/cart/add', async (req, res) => {
    const { token, item } = req.body;
    const session = await getValidSession(pool, token);
    if (!session) return res.status(404).json({ error: 'ไม่พบรอบโต๊ะ' });

    const cart = sharedCarts.get(token) || [];
    cart.push({
        cartItemId: crypto.randomBytes(6).toString('hex'),
        itemId: parseInt(item.itemId, 10),
        name: String(item.name || '').slice(0, 100),
        img: String(item.img || ''),
        quantity: Math.max(1, Math.min(50, parseInt(item.quantity, 10) || 1)),
        unitPrice: Number(item.unitPrice) || 0,
        choiceIds: Array.isArray(item.choiceIds) ? item.choiceIds : [],
        choiceNames: Array.isArray(item.choiceNames) ? item.choiceNames : [],
        specialNote: String(item.specialNote || '').slice(0, 150),
        guestId: item.guestId ? parseInt(item.guestId, 10) : null,
        guestName: String(item.guestName || 'ไม่ระบุชื่อ').slice(0, 30)
    });
    sharedCarts.set(token, cart);

    io.to(`table_${token}`).emit('cart_updated', cart);
    res.json({ success: true, cart });
});

// ลบรายการออกจากตะกร้าร่วมกันทั้งโต๊ะ
app.post('/api/customer/cart/remove', async (req, res) => {
    const { token, cartItemId } = req.body;
    const cart = sharedCarts.get(token) || [];
    const updated = cart.filter(i => i.cartItemId !== cartItemId);
    sharedCarts.set(token, updated);

    io.to(`table_${token}`).emit('cart_updated', updated);
    res.json({ success: true, cart: updated });
});

// สั่งอาหาร (คำนวณราคาใหม่ทั้งหมดจาก DB ฝั่ง Server + เช็ค ISAVAILABLE + บันทึก GUESTID)
app.post('/api/customer/orders', orderLimiter, async (req, res) => {
    const { token } = req.body;
    const items = sharedCarts.get(token) || req.body.items || [];

    if (!Array.isArray(items) || items.length === 0 || items.length > 30) {
        return res.status(400).json({ error: 'รายการอาหารไม่ถูกต้อง' });
    }

    const conn = await pool.getConnection();
    try {
        await conn.beginTransaction();
        const session = await getValidSession(conn, token);
        if (!session) throw new Error('โต๊ะถูกปิดไปแล้ว');

        const [orderResult] = await conn.query('INSERT INTO ORDERS (SESSIONID, ORDERSTATUS) VALUES (?, "PENDING")', [session.SESSIONID]);
        const orderId = orderResult.insertId;

        for (const item of items) {
            const itemId = parseInt(item.itemId, 10);
            const qty = parseInt(item.quantity, 10);
            if (isNaN(itemId) || isNaN(qty) || qty < 1 || qty > 50) {
                throw new Error('จำนวนสินค้าไม่ถูกต้อง (ต้องอยู่ระหว่าง 1-50)');
            }

            // ดึงราคาจริงและสถานะสินค้าจาก DB
            const [menuRows] = await conn.query('SELECT ITEMID, ITEMNAME, BASEPRICE, ISAVAILABLE FROM MENU_ITEM WHERE ITEMID = ?', [itemId]);
            if (menuRows.length === 0) throw new Error('ไม่พบรายการอาหารในระบบ');
            if (menuRows[0].ISAVAILABLE != 1) throw new Error(`เมนู "${menuRows[0].ITEMNAME}" สินค้าหมดชั่วคราว`);

            let calculatedUnitPrice = Number(menuRows[0].BASEPRICE);
            const validChoiceIds = [];

            // ดึงราคาตัวเลือกเสริม (ท็อปปิ้ง/เส้น/เนื้อ) จาก DB จริง
            if (Array.isArray(item.choiceIds) && item.choiceIds.length > 0) {
                const cleanIds = [...new Set(item.choiceIds.map(id => parseInt(id, 10)).filter(id => !isNaN(id)))];
                if (cleanIds.length > 0) {
                    const [choiceRows] = await conn.query(
                        `SELECT CHOICEID, EXTRAPRICE FROM OPTION_CHOICE WHERE CHOICEID IN (?)`,
                        [cleanIds]
                    );
                    for (const ch of choiceRows) {
                        calculatedUnitPrice += Number(ch.EXTRAPRICE);
                        validChoiceIds.push(ch.CHOICEID);
                    }
                }
            }

            // ตรวจสอบ GUESTID ว่ามีอยู่ใน Session นี้จริง
            let validGuestId = null;
            if (item.guestId) {
                const [gRows] = await conn.query(
                    'SELECT GUESTID FROM SESSION_GUEST WHERE GUESTID = ? AND SESSIONID = ?',
                    [parseInt(item.guestId, 10), session.SESSIONID]
                );
                if (gRows.length > 0) validGuestId = gRows[0].GUESTID;
            }

            const cleanNote = typeof item.specialNote === 'string' ? item.specialNote.trim().slice(0, 150) : '';

            const [itemResult] = await conn.query(
                'INSERT INTO ORDER_ITEM (ORDERID, ITEMID, GUESTID, QUANTITY, UNITPRICE, SPECIALNOTE) VALUES (?, ?, ?, ?, ?, ?)',
                [orderId, itemId, validGuestId, qty, calculatedUnitPrice, cleanNote]
            );

            for (const choiceId of validChoiceIds) {
                await conn.query('INSERT INTO ORDER_ITEM_OPTION (ORDERITEMID, CHOICEID) VALUES (?, ?)', [itemResult.insertId, choiceId]);
            }
        }

        await conn.commit();

        sharedCarts.delete(token);
        io.to(`table_${token}`).emit('cart_updated', []);
        io.to('staff_room').emit('staff_update', { type: 'NEW_ORDER', orderId });
        io.to(`table_${token}`).emit('order_status_changed', { orderId, status: 'PENDING' });
        res.json({ success: true, orderId });
    } catch (err) {
        await conn.rollback();
        res.status(400).json({ error: err.message });
    } finally {
        conn.release();
    }
});

app.post('/api/customer/service-request', orderLimiter, async (req, res) => {
    const { token, reqType } = req.body;
    const allowedReqTypes = ['ขออุปกรณ์', 'ขอเครื่องปรุง', 'เติมเครื่องดื่ม', 'เรียกเช็คบิล', 'อื่นๆ'];
    if (!allowedReqTypes.includes(reqType)) {
        return res.status(400).json({ error: 'ประเภทคำขอไม่ถูกต้อง' });
    }

    try {
        const session = await getValidSession(pool, token);
        if (!session) return res.status(400).json({ error: 'ไม่พบรอบโต๊ะ' });

        await pool.query('INSERT INTO SERVICE_REQUEST (SESSIONID, REQTYPE, STATUS) VALUES (?, ?, "PENDING")', [session.SESSIONID, reqType]);
        io.to('staff_room').emit('staff_update', { type: 'SERVICE_REQUEST' });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถส่งคำขอได้' });
    }
});

// ================= API ล็อกอินพนักงาน (bcrypt + JWT) =================
app.post('/api/staff/login', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบถ้วน' });

    try {
        const [rows] = await pool.query(
            `SELECT e.EMPID, e.FIRSTNAME, e.LASTNAME, e.ROLE, l.TOKEN, l.PASSWORD 
             FROM LOGIN l 
             JOIN EMPLOYEE e ON l.TOKEN = e.TOKEN 
             WHERE l.USERNAME = ?`,
            [username.trim()]
        );
        if (rows.length === 0) {
            return res.status(401).json({ error: 'ชื่อผู้ใช้งานหรือรหัสผ่านไม่ถูกต้อง' });
        }

        const user = rows[0];
        let isMatch = false;

        if (user.PASSWORD.startsWith('$2a$') || user.PASSWORD.startsWith('$2b$')) {
            isMatch = await bcrypt.compare(password, user.PASSWORD);
        } else {
            if (password === user.PASSWORD) {
                isMatch = true;
                const hashed = await bcrypt.hash(password, 10);
                await pool.query('UPDATE LOGIN SET PASSWORD = ? WHERE TOKEN = ?', [hashed, user.TOKEN]);
            }
        }

        if (!isMatch) {
            return res.status(401).json({ error: 'ชื่อผู้ใช้งานหรือรหัสผ่านไม่ถูกต้อง' });
        }

        const payload = {
            empId: user.EMPID,
            firstName: user.FIRSTNAME,
            lastName: user.LASTNAME,
            role: user.ROLE
        };
        const jwtToken = jwt.sign(payload, JWT_SECRET, { expiresIn: '12h' });

        res.json({
            success: true,
            token: jwtToken,
            employee: {
                EMPID: user.EMPID,
                FIRSTNAME: user.FIRSTNAME,
                LASTNAME: user.LASTNAME,
                ROLE: user.ROLE
            }
        });
    } catch (err) {
        res.status(500).json({ error: 'เกิดข้อผิดพลาดในการเข้าสู่ระบบ' });
    }
});

// ================= API ฝั่งพนักงานและห้องครัว (Protected by JWT) =================
app.get('/api/staff/dashboard', verifyStaff(), async (req, res) => {
    try {
        const [tables] = await pool.query(`
            SELECT dt.*, ts.SESSIONID, ts.SESSION_TOKEN, ts.OPENED_AT 
            FROM DINING_TABLE dt 
            LEFT JOIN TABLE_SESSION ts ON dt.TABLEID = ts.TABLEID AND ts.ISACTIVE = 1
            ORDER BY dt.TABLEID ASC
        `);

        for (let t of tables) {
            if (t.SESSIONID) {
                const [sumRes] = await pool.query(`
                    SELECT COALESCE(SUM(oi.QUANTITY * oi.UNITPRICE), 0) AS totalAmount
                    FROM ORDERS o JOIN ORDER_ITEM oi ON o.ORDERID = oi.ORDERID
                    WHERE o.SESSIONID = ? AND o.ORDERSTATUS != 'CANCELLED'
                `, [t.SESSIONID]);
                t.totalAmount = Number(sumRes[0].totalAmount);
            } else {
                t.totalAmount = 0;
            }
        }

        const [orders] = await pool.query(`
            SELECT o.*, dt.TABLENO, e.FIRSTNAME AS EMP_NAME
            FROM ORDERS o
            JOIN TABLE_SESSION ts ON o.SESSIONID = ts.SESSIONID
            JOIN DINING_TABLE dt ON ts.TABLEID = dt.TABLEID
            LEFT JOIN EMPLOYEE e ON o.EMPID = e.EMPID
            WHERE ts.ISACTIVE = 1
            ORDER BY FIELD(o.ORDERSTATUS, 'PENDING', 'COOKING', 'SERVED', 'CANCELLED'), o.ORDERTIME ASC
        `);

        for (let ord of orders) {
            const [items] = await pool.query(`
                SELECT oi.*, mi.ITEMNAME, sg.GUESTNAME 
                FROM ORDER_ITEM oi
                JOIN MENU_ITEM mi ON oi.ITEMID = mi.ITEMID 
                LEFT JOIN SESSION_GUEST sg ON oi.GUESTID = sg.GUESTID
                WHERE oi.ORDERID = ?
            `, [ord.ORDERID]);
            for (let item of items) {
                const [opts] = await pool.query(`
                    SELECT oc.CHOICENAME FROM ORDER_ITEM_OPTION oio
                    JOIN OPTION_CHOICE oc ON oio.CHOICEID = oc.CHOICEID WHERE oio.ORDERITEMID = ?
                `, [item.ORDERITEMID]);
                item.options = opts.map(o => o.CHOICENAME);
            }
            ord.items = items;
        }

        const [requests] = await pool.query(`
            SELECT sr.*, dt.TABLENO FROM SERVICE_REQUEST sr
            JOIN TABLE_SESSION ts ON sr.SESSIONID = ts.SESSIONID
            JOIN DINING_TABLE dt ON ts.TABLEID = dt.TABLEID
            WHERE sr.STATUS = 'PENDING' AND ts.ISACTIVE = 1
            ORDER BY sr.REQTIME ASC
        `);

        res.json({ tables, orders, requests });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถโหลดข้อมูลแดชบอร์ดได้' });
    }
});

// สร้าง QR Code ประจำโต๊ะแบบ Internal Data URL
app.get('/api/staff/tables/:tableId/qr', verifyStaff(), async (req, res) => {
    const tableId = parseInt(req.params.tableId, 10);
    if (isNaN(tableId)) return res.status(400).json({ error: 'รหัสโต๊ะไม่ถูกต้อง' });

    try {
        const [sessions] = await pool.query(
            'SELECT SESSION_TOKEN FROM TABLE_SESSION WHERE TABLEID = ? AND ISACTIVE = 1 ORDER BY SESSIONID DESC LIMIT 1',
            [tableId]
        );
        if (sessions.length === 0) return res.status(404).json({ error: 'โต๊ะนี้ยังไม่เปิดให้บริการ' });

        const scanUrl = `${req.protocol}://${req.get('host')}/scan/${tableId}`;
        const directUrl = `${req.protocol}://${req.get('host')}/?token=${sessions[0].SESSION_TOKEN}`;
        const qrDataUrl = await QRCode.toDataURL(scanUrl, { width: 260, margin: 2 });

        res.json({ qrDataUrl, scanUrl, directUrl });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถสร้าง QR Code ได้' });
    }
});

// เปิดโต๊ะ (ป้องกันการเปิดซ้ำซ้อน + คำนวณเลขรอบโต๊ะถัดไปไม่ให้กระโดด)
app.post('/api/staff/tables/:tableId/open', verifyStaff(), async (req, res) => {
    const tableId = parseInt(req.params.tableId, 10);
    if (isNaN(tableId)) return res.status(400).json({ error: 'รหัสโต๊ะไม่ถูกต้อง' });

    const conn = await pool.getConnection();
    try {
        await conn.beginTransaction();
        const [existing] = await conn.query('SELECT SESSIONID FROM TABLE_SESSION WHERE TABLEID = ? AND ISACTIVE = 1 FOR UPDATE', [tableId]);
        if (existing.length > 0) {
            throw new Error('โต๊ะนี้ถูกเปิดใช้งานอยู่แล้ว ไม่สามารถเปิดซ้ำได้');
        }

        const [maxSess] = await conn.query('SELECT COALESCE(MAX(SESSIONID), 0) + 1 AS nextId FROM TABLE_SESSION');
        const nextSessionId = maxSess[0].nextId;
        const token = crypto.randomBytes(16).toString('hex');

        await conn.query('UPDATE DINING_TABLE SET STATUS = "OCCUPIED" WHERE TABLEID = ?', [tableId]);
        await conn.query(
            'INSERT INTO TABLE_SESSION (SESSIONID, TABLEID, SESSION_TOKEN, ISACTIVE) VALUES (?, ?, ?, 1)',
            [nextSessionId, tableId, token]
        );
        await conn.commit();

        io.to('staff_room').emit('staff_update', { type: 'TABLE_OPENED' });
        res.json({ success: true });
    } catch (err) {
        await conn.rollback();
        res.status(400).json({ error: err.message });
    } finally {
        conn.release();
    }
});

// เปลี่ยนสถานะออเดอร์ (พนักงานทุกคนที่ล็อกอินเข้ามาอัปเดตสถานะและยกเลิกออเดอร์ได้)
app.patch('/api/staff/orders/:orderId/status', verifyStaff(), async (req, res) => {
    const orderId = parseInt(req.params.orderId, 10);
    const { status } = req.body;
    const allowedStatuses = ['COOKING', 'SERVED', 'CANCELLED'];

    if (isNaN(orderId) || !allowedStatuses.includes(status)) {
        return res.status(400).json({ error: 'สถานะออเดอร์ไม่ถูกต้อง' });
    }

    try {
        const [ordRows] = await pool.query(
            `SELECT ts.SESSION_TOKEN FROM ORDERS o 
             JOIN TABLE_SESSION ts ON o.SESSIONID = ts.SESSIONID 
             WHERE o.ORDERID = ?`,
            [orderId]
        );
        if (ordRows.length === 0) return res.status(404).json({ error: 'ไม่พบออเดอร์' });

        await pool.query('UPDATE ORDERS SET ORDERSTATUS = ?, EMPID = ? WHERE ORDERID = ?', [status, req.staff.empId, orderId]);

        io.to(`table_${ordRows[0].SESSION_TOKEN}`).emit('order_status_changed', { orderId, status });
        io.to('staff_room').emit('staff_update', { type: 'ORDER_UPDATED', orderId });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถอัปเดตสถานะออเดอร์ได้' });
    }
});

app.patch('/api/staff/service-requests/:reqId/done', verifyStaff(), async (req, res) => {
    const reqId = parseInt(req.params.reqId, 10);
    if (isNaN(reqId)) return res.status(400).json({ error: 'รหัสคำขอไม่ถูกต้อง' });

    try {
        await pool.query('UPDATE SERVICE_REQUEST SET STATUS = "DONE" WHERE REQID = ?', [reqId]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถอัปเดตคำขอได้' });
    }
});

// เช็คบิล & ปิดโต๊ะ (คำนวณยอดเงินใน Server + ป้องกันบิลซ้ำ + เช็กออเดอร์ค้าง + บันทึก PAYMENT & BILL_HISTORY)
app.post('/api/staff/tables/:tableId/checkout', verifyStaff(), async (req, res) => {
    const tableId = parseInt(req.params.tableId, 10);
    const { payMethod, forceClose } = req.body;
    const allowedPayMethods = ['QR PromptPay', 'เงินสด (Cash)'];

    if (isNaN(tableId) || !allowedPayMethods.includes(payMethod)) {
        return res.status(400).json({ error: 'ข้อมูลการชำระเงินไม่ถูกต้อง' });
    }

    const conn = await pool.getConnection();
    try {
        await conn.beginTransaction();

        const [sessions] = await conn.query(
            `SELECT ts.SESSIONID, ts.SESSION_TOKEN, dt.TABLENO
             FROM TABLE_SESSION ts
             JOIN DINING_TABLE dt ON ts.TABLEID = dt.TABLEID
             WHERE ts.TABLEID = ? AND ts.ISACTIVE = 1 FOR UPDATE`,
            [tableId]
        );
        if (sessions.length === 0) throw new Error('โต๊ะนี้ถูกปิดบิลไปแล้ว');
        const session = sessions[0];

        const [unserved] = await conn.query(
            `SELECT COUNT(*) AS cnt FROM ORDERS WHERE SESSIONID = ? AND ORDERSTATUS IN ('PENDING', 'COOKING')`,
            [session.SESSIONID]
        );
        if (unserved[0].cnt > 0 && !forceClose) {
            throw new Error(`ยังมีออเดอร์ค้างในครัว ${unserved[0].cnt} รายการ กรุณาเสิร์ฟให้ครบก่อนเช็คบิล`);
        }

        const [orderedRows] = await conn.query(
            `SELECT mi.ITEMNAME, oi.QUANTITY, oi.UNITPRICE
             FROM ORDERS o
             JOIN ORDER_ITEM oi ON o.ORDERID = oi.ORDERID
             LEFT JOIN MENU_ITEM mi ON oi.ITEMID = mi.ITEMID
             WHERE o.SESSIONID = ? AND o.ORDERSTATUS != 'CANCELLED'`,
            [session.SESSIONID]
        );

        const serverTotal = orderedRows.reduce(
            (sum, row) => sum + Number(row.QUANTITY || 0) * Number(row.UNITPRICE || 0),
            0
        );

        const itemsSummary = orderedRows
            .map(r => `${r.ITEMNAME || 'รายการ'} x${r.QUANTITY}`)
            .join(', ');

        const [maxPay] = await conn.query('SELECT COALESCE(MAX(PAYID), 0) + 1 AS nextPayId FROM PAYMENT');
        const nextPayId = maxPay[0].nextPayId;

        await conn.query(
            'INSERT INTO PAYMENT (PAYID, SESSIONID, TOTALAMOUNT, PAYMETHOD) VALUES (?, ?, ?, ?)',
            [nextPayId, session.SESSIONID, serverTotal, payMethod]
        );

        const [billRes] = await conn.query(
            `INSERT INTO BILL_HISTORY (SESSIONID, TABLENO, TOTALAMOUNT, PAYMETHOD, ITEMS_SUMMARY)
             VALUES (?, ?, ?, ?, ?)`,
            [session.SESSIONID, session.TABLENO, serverTotal, payMethod, itemsSummary || null]
        );

        await conn.query('UPDATE TABLE_SESSION SET ISACTIVE = 0, CLOSED_AT = NOW() WHERE SESSIONID = ?', [session.SESSIONID]);
        await conn.query('UPDATE DINING_TABLE SET STATUS = "AVAILABLE" WHERE TABLEID = ?', [tableId]);

        await conn.commit();
        sharedCarts.delete(session.SESSION_TOKEN);
        io.to(`table_${session.SESSION_TOKEN}`).emit('session_closed', { sessionId: session.SESSIONID });
        io.to('staff_room').emit('staff_update', { type: 'TABLE_CLOSED' });
        res.json({ success: true, totalAmount: serverTotal, billId: billRes.insertId });
    } catch (err) {
        await conn.rollback();
        res.status(400).json({ error: err.message });
    } finally {
        conn.release();
    }
});

// ประวัติบิลย้อนหลัง (คืนค่าทั้ง bills จาก BILL_HISTORY และ payments เดิมเพื่อความเข้ากันได้กับหน้าเว็บ)
app.get('/api/staff/history', verifyStaff(), async (req, res) => {
    try {
        const [payments] = await pool.query(`
            SELECT p.*, ts.OPENED_AT, ts.CLOSED_AT, dt.TABLENO
            FROM PAYMENT p
            JOIN TABLE_SESSION ts ON p.SESSIONID = ts.SESSIONID
            JOIN DINING_TABLE dt ON ts.TABLEID = dt.TABLEID
            ORDER BY p.PAIDAT DESC LIMIT 50
        `);

        for (let pay of payments) {
            const [items] = await pool.query(`
                SELECT oi.QUANTITY, oi.UNITPRICE, oi.SPECIALNOTE, mi.ITEMNAME, sg.GUESTNAME
                FROM ORDERS o
                JOIN ORDER_ITEM oi ON o.ORDERID = oi.ORDERID
                JOIN MENU_ITEM mi ON oi.ITEMID = mi.ITEMID
                LEFT JOIN SESSION_GUEST sg ON oi.GUESTID = sg.GUESTID
                WHERE o.SESSIONID = ? AND o.ORDERSTATUS != 'CANCELLED'
            `, [pay.SESSIONID]);
            pay.items = items;
        }

        const [bills] = await pool.query(`
            SELECT BILLID, SESSIONID, TABLENO, TOTALAMOUNT, PAYMETHOD, ITEMS_SUMMARY, PAIDAT
            FROM BILL_HISTORY
            ORDER BY PAIDAT DESC, BILLID DESC
            LIMIT 50
        `);

        res.json({ payments, bills });
    } catch (err) {
        res.status(500).json({ error: 'ไม่สามารถโหลดประวัติบิลได้' });
    }
});

ensureBillHistoryTable().then(() => {
    server.listen(PORT, () => console.log(`Secure Server running on port ${PORT}`));
});
