const express = require('express');
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 4000;

// MongoDB connection
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

let db;

// Connect to MongoDB
async function connectDB() {
  try {
    await client.connect();
    db = client.db('simu_store');
    console.log('Connected to MongoDB successfully!');
    
    // Create admin user if not exists
    const adminExists = await db.collection('admins').findOne({ email: process.env.ADMIN_EMAIL });
    if (!adminExists) {
      const hashedPassword = await bcrypt.hash(process.env.ADMIN_PASSWORD, 10);
      await db.collection('admins').insertOne({
        email: process.env.ADMIN_EMAIL,
        password: hashedPassword,
        createdAt: new Date()
      });
      console.log('Admin user created');
    }
  } catch (error) {
    console.error('MongoDB connection error:', error);
  }
}

// Middleware
app.use(cors({
  origin: ['http://localhost:5173', 'http://localhost:5174', /\.netlify\.app$/],
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Auth middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid token' });
    }
    req.user = user;
    next();
  });
};

// Routes

// Admin login
app.post('/api/admin/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    const admin = await db.collection('admins').findOne({ email });
    if (!admin) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const validPassword = await bcrypt.compare(password, admin.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { id: admin._id, email: admin.email },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({ token, admin: { id: admin._id, email: admin.email } });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Get all phones (public)
app.get('/api/phones', async (req, res) => {
  try {
    const phones = await db.collection('phones').find({}).toArray();
    res.json(phones);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch phones' });
  }
});

// Get phone by ID (public)
app.get('/api/phones/:id', async (req, res) => {
  try {
    const phone = await db.collection('phones').findOne({ _id: new ObjectId(req.params.id) });
    if (!phone) {
      return res.status(404).json({ error: 'Phone not found' });
    }
    res.json(phone);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch phone' });
  }
});

// Add new phone (admin only)
app.post('/api/phones', authenticateToken, async (req, res) => {
  try {
    const phoneData = {
      ...req.body,
      createdAt: new Date(),
      updatedAt: new Date()
    };
    
    const result = await db.collection('phones').insertOne(phoneData);
    const newPhone = await db.collection('phones').findOne({ _id: result.insertedId });
    
    res.status(201).json(newPhone);
  } catch (error) {
    res.status(500).json({ error: 'Failed to add phone' });
  }
});

// Update phone (admin only)
app.put('/api/phones/:id', authenticateToken, async (req, res) => {
  try {
    const updateData = {
      ...req.body,
      updatedAt: new Date()
    };
    
    const result = await db.collection('phones').updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: updateData }
    );
    
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Phone not found' });
    }
    
    const updatedPhone = await db.collection('phones').findOne({ _id: new ObjectId(req.params.id) });
    res.json(updatedPhone);
  } catch (error) {
    res.status(500).json({ error: 'Failed to update phone' });
  }
});

// Delete phone (admin only)
app.delete('/api/phones/:id', authenticateToken, async (req, res) => {
  try {
    const result = await db.collection('phones').deleteOne({ _id: new ObjectId(req.params.id) });
    
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'Phone not found' });
    }
    
    res.json({ message: 'Phone deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to delete phone' });
  }
});

// Get dashboard stats (admin only)
app.get('/api/admin/stats', authenticateToken, async (req, res) => {
  try {
    const totalPhones = await db.collection('phones').countDocuments();
    const recentPhones = await db.collection('phones')
      .find({})
      .sort({ createdAt: -1 })
      .limit(5)
      .toArray();
    
    res.json({
      totalPhones,
      recentPhones
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch stats' });
  }
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Start server
connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
});

module.exports = app;
