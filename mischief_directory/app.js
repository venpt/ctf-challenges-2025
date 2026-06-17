const express = require('express');
const session = require('express-session');
const FileStore = require('session-file-store')(session);
const ldap = require('ldapjs');
const PQueue = require('p-queue').default;
const app = express();
const PORT = process.env.PORT || 5000;


// LDAP Configuration
const LDAP_SERVER = process.env.LDAP_SERVER || 'ldap://openldap:389';
const LDAP_BASE_DN = 'dc=ctf,dc=local';
const LDAP_ADMIN_DN = 'cn=admin,dc=ctf,dc=local';
const LDAP_ADMIN_PWD = 'Ttai0tatatYy56a9tyaj9aga6awi_Fff2a22';

// LDAP Connection Pool Configuration
const MAX_LDAP_CONNECTIONS = 20; // Maximum concurrent LDAP operations
const LDAP_OPERATION_TIMEOUT = 5000; // 5 seconds
const CONNECTION_IDLE_TIMEOUT = 60000; // 1 minute

// Create queue to limit concurrent LDAP operations
const ldapQueue = new PQueue({ 
  concurrency: MAX_LDAP_CONNECTIONS,
  timeout: 15000, // 15s total timeout including queue wait
  throwOnTimeout: true
});

// Connection pool - simple array with lifecycle management
const connectionPool = [];
const MAX_POOL_SIZE = 20;

// Middleware
app.use(express.urlencoded({ extended: true, limit: '10kb' }));
app.use(express.json({ limit: '10kb' }));

// Custom session store that only creates sessions for authenticated users
app.use(session({
     store: new FileStore({
       path: './sessions',
       ttl: 21600, // 24 hours in seconds
       reapInterval: 3600 // Clean up every hour
     }),
     secret: process.env.SECRET_KEY || 'FWafi2tTIJ{29a2a_Fa9fa2A!',
     resave: false,
     saveUninitialized: false,
     cookie: { 
       secure: false,
       maxAge: 6 * 60 * 60 * 1000 // 24 hours
     }
   }));

// View engine
app.set('view engine', 'ejs');
app.set('views', './views');

// Serve static files
app.use(express.static('static'));

// Request timeout middleware - 15 seconds max
app.use((req, res, next) => {
  req.setTimeout(15000, () => {
    console.log('[TIMEOUT] Request timeout');
    res.status(408).send('Request timeout');
  });
  next();
});

// Forbidden characters and attributes
const FORBIDDEN_CHARS = ['(', ')', '&', '|', '=', '>', '<', '~', '\\', '\x00'];
const FORBIDDEN_OPERATIONAL_ATTRS = [
  'createtimestamp',
  'modifytimestamp',
  'name',
  'objectclass',
  'structuralobjectclass',
  'subschemasubentry',
  'creatorsname',
  'entrydn',
  'entryuuid',
  'hassubordinates',
  'modifiersname',
  'userpassword',
  'sn'
];

// Helper: Create a fresh LDAP client
function createLdapClient() {
  const client = ldap.createClient({
    url: LDAP_SERVER,
    timeout: LDAP_OPERATION_TIMEOUT,
    connectTimeout: LDAP_OPERATION_TIMEOUT,
    idleTimeout: CONNECTION_IDLE_TIMEOUT,
    reconnect: false // We'll create new clients instead of reconnecting
  });
  
  // Track creation time for pool management
  client._createdAt = Date.now();
  client._inUse = false;
  
  // Error handler - just log, we'll handle errors in operations
  client.on('error', (err) => {
    console.error('[LDAP] Client error:', err.message);
  });
  
  return client;
}

// Helper: Get a client from pool or create new one
function getPooledClient() {
  // Try to reuse an idle client that's not too old
  const now = Date.now();
  for (let i = 0; i < connectionPool.length; i++) {
    const client = connectionPool[i];
    if (!client._inUse && (now - client._createdAt) < CONNECTION_IDLE_TIMEOUT) {
      client._inUse = true;
      return client;
    }
  }
  
  // Create new client if pool not full
  if (connectionPool.length < MAX_POOL_SIZE) {
    const client = createLdapClient();
    client._inUse = true;
    connectionPool.push(client);
    return client;
  }
  
  // Pool full and all busy - create temporary client
  console.log('[LDAP] Pool full, creating temporary client');
  return createLdapClient();
}

// Helper: Return client to pool or destroy it
function releaseClient(client, destroy = false) {
  if (!client) return;
  
  if (destroy) {
    try {
      client.unbind();
      client.destroy();
    } catch (err) {
      // Ignore errors during cleanup
    }
    
    // Remove from pool
    const index = connectionPool.indexOf(client);
    if (index > -1) {
      connectionPool.splice(index, 1);
    }
    return;
  }
  
  // Return to pool
  client._inUse = false;
}

// Helper: Clean up old/stale connections from pool
function cleanupConnectionPool() {
  const now = Date.now();
  for (let i = connectionPool.length - 1; i >= 0; i--) {
    const client = connectionPool[i];
    if (!client._inUse && (now - client._createdAt) > CONNECTION_IDLE_TIMEOUT) {
      console.log('[LDAP] Removing stale connection from pool');
      try {
        client.unbind();
        client.destroy();
      } catch (err) {
        // Ignore
      }
      connectionPool.splice(i, 1);
    }
  }
}

// Clean up pool every minute
setInterval(cleanupConnectionPool, 60000);

// Helper: Check forbidden characters
function checkForbiddenChars(input) {
  if (!input) return null;
  for (const char of FORBIDDEN_CHARS) {
    if (input.includes(char)) {
      return 'Forbidden character detected!';
    }
  }
  return null;
}

// Helper: Escape LDAP filter (for authentication only)
function escapeLdapFilter(input) {
  if (!input) return '';
  return input
    .replace(/\\/g, '\\5c')
    .replace(/\(/g, '\\28')
    .replace(/\)/g, '\\29')
    .replace(/\x00/g, '\\00')
    .replace(/&/g, '\\26')
    .replace(/\|/g, '\\7c')
    .replace(/=/g, '\\3d')
    .replace(/>/g, '\\3e')
    .replace(/</g, '\\3c')
    .replace(/~/g, '\\7e');
}

// LDAP Authentication - wrapped in queue
async function ldapAuthenticate(username, password) {
  return ldapQueue.add(async () => {
    return new Promise((resolve, reject) => {
      const client = getPooledClient();
      let completed = false;
      
      // Safety timeout
      const safetyTimeout = setTimeout(() => {
        if (!completed) {
          console.log('[AUTH] Safety timeout triggered');
          completed = true;
          releaseClient(client, true); // Destroy on timeout
          resolve(false);
        }
      }, LDAP_OPERATION_TIMEOUT + 1000);
      
      // Bind as admin to search
      client.bind(LDAP_ADMIN_DN, LDAP_ADMIN_PWD, (err) => {
        if (completed) return;
        
        if (err) {
          console.log('[AUTH] Admin bind failed:', err.message);
          clearTimeout(safetyTimeout);
          completed = true;
          releaseClient(client, true); // Destroy on error
          return resolve(false);
        }
        
        // Minimal escaping - vulnerable to LDAP injection!
        const safeUsername = escapeLdapFilter(username);
        const safePassword = escapeLdapFilter(password);
        const filter = `(&(objectClass=inetOrgPerson)(uid=${safeUsername})(userPassword=${safePassword}))`;
        
        const opts = {
          filter: filter,
          scope: 'sub',
          attributes: ['uid', 'dn'],
          timeLimit: 5
        };
        
        client.search(LDAP_BASE_DN, opts, (err, res) => {
          if (completed) return;
          
          if (err) {
            console.log('[AUTH] Search error:', err.message);
            clearTimeout(safetyTimeout);
            completed = true;
            releaseClient(client, true);
            return resolve(false);
          }
          
          let found = false;
          
          res.on('searchEntry', (entry) => {
            found = true;
            console.log('[AUTH] Found user:', entry.objectName);
          });
          
          res.on('error', (err) => {
            if (completed) return;
            console.log('[AUTH] Search result error:', err.message);
            clearTimeout(safetyTimeout);
            completed = true;
            releaseClient(client, true);
            resolve(false);
          });
          
          res.on('end', (result) => {
            if (completed) return;
            clearTimeout(safetyTimeout);
            completed = true;
            releaseClient(client, false); // Return to pool on success
            resolve(found);
          });
        });
      });
    });
  });
}

// LDAP Search (Vulnerable) - wrapped in queue
async function ldapSearchDirectory(employeeName) {
  const employeeNameLower = employeeName.toLowerCase();
  
  // Check for forbidden attributes
  for (const attr of FORBIDDEN_OPERATIONAL_ATTRS) {
    if (employeeNameLower.includes(attr)) {
      return [];
    }
  }
  
  return ldapQueue.add(async () => {
    return new Promise((resolve, reject) => {
      const client = getPooledClient();
      let completed = false;
      
      // Safety timeout
      const safetyTimeout = setTimeout(() => {
        if (!completed) {
          console.error('[LDAP] Search safety timeout');
          completed = true;
          releaseClient(client, true);
          resolve(null);
        }
      }, LDAP_OPERATION_TIMEOUT + 1000);
      
      // Bind as admin
      client.bind(LDAP_ADMIN_DN, LDAP_ADMIN_PWD, (err) => {
        if (completed) return;
        
        if (err) {
          console.error('[LDAP] Bind failed:', err.message);
          clearTimeout(safetyTimeout);
          completed = true;
          releaseClient(client, true);
          return resolve(null);
        }
        
        // Vulnerable filter - no escaping!
        const filter = `(&(objectClass=inetOrgPerson)(uid=${employeeName}))`;
        
        const opts = {
          filter: filter,
          scope: 'sub',
          attributes: ['uid', 'cn'],
          timeLimit: 5
        };
        
        const results = [];
        
        try {
          client.search(LDAP_BASE_DN, opts, (err, res) => {
            if (completed) return;
            
            if (err) {
              console.error('[LDAP] Search error:', err.message);
              clearTimeout(safetyTimeout);
              completed = true;
              releaseClient(client, true);
              return resolve(null);
            }
            
            res.on('searchEntry', (entry) => {
              try {
                const obj = entry.pojo;
                results.push({
                  uid: obj.attributes.find(a => a.type === 'uid')?.values[0] || 'N/A',
                  cn: obj.attributes.find(a => a.type === 'cn')?.values[0] || 'N/A'
                });
              } catch (e) {
                console.error('[LDAP] Entry parse error:', e.message);
              }
            });
            
            res.on('error', (err) => {
              if (completed) return;
              console.error('[LDAP] Search result error:', err.message);
              clearTimeout(safetyTimeout);
              completed = true;
              releaseClient(client, true);
              resolve(null);
            });
            
            res.on('end', (result) => {
              if (completed) return;
              clearTimeout(safetyTimeout);
              completed = true;
              releaseClient(client, false); // Return to pool
              resolve(results);
            });
          });
        } catch (parseError) {
          console.error('[LDAP] Filter parse error:', parseError.message);
          clearTimeout(safetyTimeout);
          completed = true;
          releaseClient(client, true);
          resolve([]);
        }
      });
    });
  });
}

// Routes
app.get('/login', (req, res) => {
  if (req.session.authenticated) {
    return res.redirect('/dashboard');
  }
  res.render('login', { error: null });
});

app.get('/', (req, res) => {
  if (req.session.authenticated) {
    return res.redirect('/dashboard');
  }
  res.render('login', { error: null });
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  // Check forbidden characters
  let error = checkForbiddenChars(username);
  if (error) {
    return res.render('login', { error });
  }

  error = checkForbiddenChars(password);
  if (error) {
    return res.render('login', { error });
  }

  // Authenticate
  const authenticated = await ldapAuthenticate(username, password);

  if (authenticated) {
    req.session.authenticated = true;
    req.session.username = username;
    return res.redirect('/dashboard');
  }

  res.render('login', { error: 'Invalid credentials' });
});

app.get('/dashboard', (req, res) => {
  if (!req.session.authenticated) {
    return res.redirect('/');
  }

  res.render('dashboard', {
    username: req.session.username || 'Unknown',
    error: null,
    results: null,
    lastSearch: ''
  });
});

app.post('/dashboard', async (req, res) => {
  if (!req.session.authenticated) {
    return res.redirect('/');
  }

  const { employee_name, secret_passcode } = req.body;
  const EXPECTED_PASSCODE = 'adm1ntrex24r';

  if (secret_passcode.toLowerCase() !== EXPECTED_PASSCODE.toLowerCase()) {
    return res.render('dashboard', {
      username: req.session.username,
      error: "Who are you?! You're not one of us!",
      results: null,
      lastSearch: employee_name
    });
  }

  // Perform vulnerable LDAP search
  const results = await ldapSearchDirectory(employee_name);

  if (results === null) {
    return res.render('dashboard', {
      username: req.session.username,
      error: 'An internal error occurred during directory search.',
      results: null,
      lastSearch: employee_name
    });
  }

  if (results.length === 0) {
    return res.render('dashboard', {
      username: req.session.username,
      error: `No employees found matching '${employee_name}'.`,
      results: null,
      lastSearch: employee_name
    });
  }

  res.render('dashboard', {
    username: req.session.username,
    error: null,
    results: results,
    lastSearch: employee_name
  });
});

app.get('/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/');
});

// Start server
const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});

// Global error handlers to prevent crashes
process.on('uncaughtException', (err) => {
  console.error('[UNCAUGHT] Exception:', err.message);
  // Don't exit - keep server running
});

process.on('unhandledRejection', (reason, promise) => {
  console.error('[UNHANDLED] Rejection:', reason);
});