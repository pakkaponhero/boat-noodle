const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const cors = require('cors');
const path = require('path');
const QRCode = require('qrcode');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// เชื่อมต่อฐานข้อมูล TiDB Cloud (รับค่าจาก Environment Variables บน Render)
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'test',
    ssl: process.env.DB_HOST ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : undefined,
    waitForConnections: true,
    connectionLimit: 10
});

// 1. สร้างรูป QR Code ประจำโต๊ะ (เข้าดูได้ที่ /api/tables/5/qr)
app.get('/api/tables/:tableId/qr', async (req, res) => {
    const hostUrl = `${req.protocol}://${req.get('host')}/scan/${req.params.tableId}`;
    const qrDataUrl = await QRCode.toDataURL(hostUrl);
    res.send(`
        <div style="text-align:center;font-family:sans-serif;padding:40px;">
            <h2>สแกนสั่งอาหาร โต๊ะ ${req.params.tableId}</h2>
            <img src="${qrDataUrl}" width="260" style="border:1px solid #ddd;padding:10px;border-radius:12px;"/>
            <p style="color:#666;">${hostUrl}</p>
        </div>
    `);
});

// 2. ตรวจสอบสถานะโต๊ะเมื่อลูกค้าสแกน QR Code
app.get('/scan/:tableId', async (req, res) => {
    const { tableId } = req.params;
    try {
        const [sessions] = await pool.query(
            'SELECT SESSION_TOKEN FROM TABLE_SESSION WHERE TABLEID = ? AND ISACTIVE = 1 ORDER BY SESSIONID DESC LIMIT 1',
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
    const { token } = req.params;
    try {
        const [sessions] = await pool.query(
            `SELECT ts.*, dt.TABLENO FROM TABLE_SESSION ts 
             JOIN DINING_TABLE dt ON ts.TABLEID = dt.TABLEID 
             WHERE ts.SESSION_TOKEN = ? AND ts.ISACTIVE = 1`,
            [token]
        );
        if (sessions.length === 0) return res.status(404).json({ error: 'ไม่พบรอบการเปิดโต๊ะ หรือเช็คบิลไปแล้ว' });

        const session = sessions[0];
        const [categories] = await pool.query('SELECT * FROM CATEGORY');
        const [menuItems] = await pool.query('SELECT * FROM MENU_ITEM');
        const [optionGroups] = await pool.query('SELECT * FROM OPTION_GROUP');
        const [optionChoices] = await pool.query('SELECT * FROM OPTION_CHOICE');

        const [orders] = await pool.query('SELECT * FROM ORDERS WHERE SESSIONID = ? ORDER BY ORDERTIME DESC', [session.SESSIONID]);
        for (let ord of orders) {
            const [items] = await pool.query(
                `SELECT oi.*, mi.ITEMNAME FROM ORDER_ITEM oi 
                 JOIN MENU_ITEM mi ON oi.ITEMID = mi.ITEMID WHERE oi.ORDERID = ?`,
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
        res.json({ session, categories, menuItems, optionGroups, optionChoices, orders });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/customer/orders', async (req, res) => {
    const { token, items } = req.body;
    const conn = await pool.getConnection();
    try {
        await conn.beginTransaction();
        const [sessions] = await conn.query('SELECT SESSIONID FROM TABLE_SESSION WHERE SESSION_TOKEN = ? AND ISACTIVE = 1', [token]);
        if (sessions.length === 0) throw new Error('โต๊ะถูกปิดไปแล้ว');
        const sessionId = sessions[0].SESSIONID;

        const [orderResult] = await conn.query('INSERT INTO ORDERS (SESSIONID, ORDERSTATUS) VALUES (?, "PENDING")', [sessionId]);
        const orderId = orderResult.insertId;

        for (const item of items) {
            const [itemResult] = await conn.query(
                'INSERT INTO ORDER_ITEM (ORDERID, ITEMID, QUANTITY, UNITPRICE, SPECIALNOTE) VALUES (?, ?, ?, ?, ?)',
                [orderId, item.itemId, item.quantity, item.unitPrice, item.specialNote || '']
            );
            if (item.choiceIds && item.choiceIds.length > 0) {
                for (const choiceId of item.choiceIds) {
                    await conn.query('INSERT INTO ORDER_ITEM_OPTION (ORDERITEMID, CHOICEID) VALUES (?, ?)', [itemResult.insertId, choiceId]);
                }
            }
        }
        await conn.commit();
        io.emit('staff_update', { type: 'NEW_ORDER', orderId });
        res.json({ success: true, orderId });
    } catch (err) {
        await conn.rollback();
        res.status(400).json({ error: err.message });
    } finally {
        conn.release();
    }
});

app.post('/api/customer/service-request', async (req, res) => {
    const { token, reqType } = req.body;
    try {
        const [sessions] = await pool.query('SELECT SESSIONID FROM TABLE_SESSION WHERE SESSION_TOKEN = ? AND ISACTIVE = 1', [token]);
        if (sessions.length === 0) return res.status(400).json({ error: 'ไม่พบรอบโต๊ะ' });

        await pool.query('INSERT INTO SERVICE_REQUEST (SESSIONID, REQTYPE, STATUS) VALUES (?, ?, "PENDING")', [sessions[0].SESSIONID, reqType]);
        io.emit('staff_update', { type: 'SERVICE_REQUEST' });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ================= API ล็อกอินพนักงาน (LOGIN & EMPLOYEE) =================
app.post('/api/staff/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const [rows] = await pool.query(
            `SELECT e.EMPID, e.FIRSTNAME, e.LASTNAME, e.ROLE, l.TOKEN 
             FROM LOGIN l 
             JOIN EMPLOYEE e ON l.TOKEN = e.TOKEN 
             WHERE l.USERNAME = ? AND l.PASSWORD = ?`,
            [username, password]
        );
        if (rows.length === 0) {
            return res.status(401).json({ error: 'ชื่อผู้ใช้งานหรือรหัสผ่านไม่ถูกต้อง' });
        }
        res.json({ success: true, employee: rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ================= API ฝั่งพนักงานและห้องครัว =================
app.get('/api/staff/dashboard', async (req, res) => {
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
                    WHERE o.SESSIONID = ?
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
            ORDER BY FIELD(o.ORDERSTATUS, 'PENDING', 'COOKING', 'SERVED'), o.ORDERTIME ASC
        `);

        for (let ord of orders) {
            const [items] = await pool.query(`
                SELECT oi.*, mi.ITEMNAME FROM ORDER_ITEM oi
                JOIN MENU_ITEM mi ON oi.ITEMID = mi.ITEMID WHERE oi.ORDERID = ?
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
        res.status(500).json({ error: err.message });
    }
});

// ================= API ประวัติบิลและการชำระเงินย้อนหลัง =================
app.get('/api/staff/history', async (req, res) => {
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
                SELECT oi.QUANTITY, oi.UNITPRICE, oi.SPECIALNOTE, mi.ITEMNAME
                FROM ORDERS o
                JOIN ORDER_ITEM oi ON o.ORDERID = oi.ORDERID
                JOIN MENU_ITEM mi ON oi.ITEMID = mi.ITEMID
                WHERE o.SESSIONID = ?
            `, [pay.SESSIONID]);
            pay.items = items;
        }

        res.json({ payments });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/staff/tables/:tableId/open', async (req, res) => {
    const { tableId } = req.params;
    const token = crypto.randomBytes(12).toString('hex');
    try {
        await pool.query('UPDATE DINING_TABLE SET STATUS = "OCCUPIED" WHERE TABLEID = ?', [tableId]);
        await pool.query('INSERT INTO TABLE_SESSION (TABLEID, SESSION_TOKEN, ISACTIVE) VALUES (?, ?, 1)', [tableId, token]);
        io.emit('staff_update', { type: 'TABLE_OPENED' });
        res.json({ success: true, token });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.patch('/api/staff/orders/:orderId/status', async (req, res) => {
    const { orderId } = req.params;
    const { status, empId } = req.body;
    try {
        await pool.query('UPDATE ORDERS SET ORDERSTATUS = ?, EMPID = ? WHERE ORDERID = ?', [status, empId || 1, orderId]);
        io.emit('order_status_changed', { orderId, status });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.patch('/api/staff/service-requests/:reqId/done', async (req, res) => {
    try {
        await pool.query('UPDATE SERVICE_REQUEST SET STATUS = "DONE" WHERE REQID = ?', [req.params.reqId]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/staff/tables/:tableId/checkout', async (req, res) => {
    const { tableId } = req.params;
    const { sessionId, totalAmount, payMethod } = req.body;
    const conn = await pool.getConnection();
    try {
        await conn.beginTransaction();
        await conn.query('INSERT INTO PAYMENT (SESSIONID, TOTALAMOUNT, PAYMETHOD) VALUES (?, ?, ?)', [sessionId, totalAmount, payMethod]);
        await conn.query('UPDATE TABLE_SESSION SET ISACTIVE = 0, CLOSED_AT = NOW() WHERE SESSIONID = ?', [sessionId]);
        await conn.query('UPDATE DINING_TABLE SET STATUS = "AVAILABLE" WHERE TABLEID = ?', [tableId]);
        await conn.commit();
        io.emit('session_closed', { sessionId });
        res.json({ success: true });
    } catch (err) {
        await conn.rollback();
        res.status(500).json({ error: err.message });
    } finally {
        conn.release();
    }
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Server running on port ${PORT}`));
