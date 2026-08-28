const express = require('express');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const swaggerUi = require('swagger-ui-express');
const swaggerJsdoc = require('swagger-jsdoc');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'skill_nexis_secret_key_2026';

app.use(express.json());
app.use(cors());

// --- 1. RATE LIMITING MIDDLEWARE ---
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // Limit each IP to 100 requests per window
    message: { error: 'Too many requests from this IP. Please try again after 15 minutes.' }
});
app.use('/api/', apiLimiter);

// --- IN-MEMORY DATABASE DATA NODES ---
const users = [];
const posts = [];

// --- 2. SWAGGER API CONFIGURATION LAYOUT ---
const swaggerOptions = {
    definition: {
        openapi: '3.0.0',
        info: {
            title: 'Skill Nexis Blog Platform API',
            version: '1.0.0',
            description: 'Week 3 RESTful API project featuring JWT authentication, routing, and verification protocols.',
        },
        servers: [{ url: `http://localhost:${PORT}` }],
        components: {
            securitySchemes: {
                BearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' }
            }
        }
    },
    apis: ['./server.js']
};
const swaggerSpecs = swaggerJsdoc(swaggerOptions);
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerSpecs));

// --- 3. JWT VERIFICATION MIDDLEWARE ---
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) return res.status(401).json({ error: 'Access Denied: Missing Bearer Token' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Forbidden: Invalid or Expired Token' });
        req.user = user;
        next();
    });
};

// --- 4. REST ENDPOINTS ---

/**
 * @swagger
 * /api/auth/register:
 *   post:
 *     summary: Register a new user account profile node
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             properties:
 *               username: { type: string }
 *               password: { type: string }
 *     responses:
 *       201: { description: User registered successfully }
 */
app.post('/api/auth/register', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and Password are required fields.' });
    
    if (users.find(u => u.username === username)) return res.status(400).json({ error: 'Username is already taken.' });

    const newUser = { id: users.length + 1, username, password };
    users.push(newUser);
    res.status(201).json({ message: 'User registered successfully!', userId: newUser.id });
});

/**
 * @swagger
 * /api/auth/login:
 *   post:
 *     summary: Authenticate user credentials and return a token payload
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             properties:
 *               username: { type: string }
 *               password: { type: string }
 *     responses:
 *       200: { description: Returns JWT Token }
 */
app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    const user = users.find(u => u.username === username && u.password === password);
    if (!user) return res.status(401).json({ error: 'Invalid username or password.' });

    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '1h' });
    res.json({ message: 'Login successful!', token });
});

/**
 * @swagger
 * /api/posts:
 *   get:
 *     summary: Retrieve all blog posts with an optional search query filter
 *     parameters:
 *       - in: query
 *         name: search
 *         schema: { type: string }
 *     responses:
 *       200: { description: Array list of posts }
 */
app.get('/api/posts', (req, res) => {
    const { search } = req.query;
    let results = posts;
    if (search) {
        results = posts.filter(p => p.title.toLowerCase().includes(search.toLowerCase()));
    }
    res.json(results);
});

/**
 * @swagger
 * /api/posts:
 *   post:
 *     summary: Create a new blog post (Requires JWT Authentication Bearer Header)
 *     security:
 *       - BearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             properties:
 *               title: { type: string }
 *               content: { type: string }
 *     responses:
 *       201: { description: Post item created successfully }
 */
app.post('/api/posts', authenticateToken, (req, res) => {
    const { title, content } = req.body;
    if (!title || !content) return res.status(400).json({ error: 'Title and Content are required.' });

    const newPost = {
        id: posts.length + 1,
        title,
        content,
        author: req.user.username,
        likes: 0,
        comments: []
    };
    posts.push(newPost);
    res.status(201).json({ message: 'Post created successfully!', post: newPost });
});

app.listen(PORT, () => {
    console.log(`🚀 Node Server running smoothly!`);
    console.log(`📄 View API docs interface here: http://localhost:${PORT}/api-docs`);
});
