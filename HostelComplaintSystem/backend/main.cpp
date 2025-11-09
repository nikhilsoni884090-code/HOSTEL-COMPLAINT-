#include <iostream>
#include <string>
#include <fstream>
#include <map>
#include "httplib.h"      // HTTP Server Library
#include "sqlite3.h"      // SQLite Database
#include "json.hpp"     // JSON Library

// Use nlohmann/json for convenience
using json = nlohmann::json;

// Global database handle
sqlite3* db;

// Function to execute SQL queries.
// A helper to reduce boilerplate code.
bool exec_sql(const std::string& sql) {
    char* zErrMsg = 0;
    int rc = sqlite3_exec(db, sql.c_str(), 0, 0, &zErrMsg);
    if (rc != SQLITE_OK) {
        std::cerr << "SQL error: " << zErrMsg << std::endl;
        sqlite3_free(zErrMsg);
        return false;
    }
    return true;
}

// Initialize the database and create tables
void initDatabase() {
    int rc = sqlite3_open("../data.db", &db); // Open DB file at root
    if (rc) {
        std::cerr << "Can't open database: " << sqlite3_errmsg(db) << std::endl;
        return;
    }

    // Wait up to 5 seconds if the database is locked
    sqlite3_busy_timeout(db, 5000); 

    std::cout << "Database opened successfully." << std::endl;

    // Create students table
    std::string sql_students = R"(
    CREATE TABLE IF NOT EXISTS students (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        name     TEXT NOT NULL,
        email    TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    );)";
    exec_sql(sql_students);

    // Create admins table
    std::string sql_admins = R"(
    CREATE TABLE IF NOT EXISTS admins (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        name     TEXT NOT NULL,
        email    TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    );)";
    exec_sql(sql_admins);

    // Create complaints table
    std::string sql_complaints = R"(
    CREATE TABLE IF NOT EXISTS complaints (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id    INTEGER NOT NULL,
        title         TEXT NOT NULL,
        description   TEXT NOT NULL,
        category      TEXT NOT NULL,
        date_filed    DATETIME DEFAULT CURRENT_TIMESTAMP,
        status        TEXT DEFAULT 'Pending',
        admin_remark  TEXT DEFAULT 'N/A',
        proof_path    TEXT,
        FOREIGN KEY (student_id) REFERENCES students (id)
    );)";
    exec_sql(sql_complaints);

    // --- ADMIN FIX ---
    // Insert default admin (if not exists)
    // Storing plain-text 'admin123' to bypass Python's broken hashlib
    std::string sql_admin_insert = "INSERT OR IGNORE INTO admins (name, email, password) VALUES ('Admin', 'admin@hostel.com', 'admin123');";
    exec_sql(sql_admin_insert);


    std::cout << "Database initialized." << std::endl;
}

// Helper function to get student ID from email
int getStudentIdByEmail(const std::string& email) {
    sqlite3_stmt* stmt;
    std::string sql = "SELECT id FROM students WHERE email = ?;";
    int student_id = -1;

    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, email.c_str(), -1, SQLITE_STATIC);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            student_id = sqlite3_column_int(stmt, 0);
        }
    }
    sqlite3_finalize(stmt);
    return student_id;
}


int main() {
    // Initialize database first
    initDatabase();

    // Create HTTP server
    httplib::Server svr;

    // === NEW AUTH ENDPOINTS ===

    // POST /api/register
    svr.Post("/api/register", [](const httplib::Request& req, httplib::Response& res) {
        json j = json::parse(req.body);
        std::string name = j["name"];
        std::string email = j["email"];
        std::string password_hash = j["password_hash"];

        std::string sql = "INSERT INTO students (name, email, password) VALUES (?, ?, ?);";
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0) != SQLITE_OK) {
            res.status = 500;
            res.set_content(R"({"error":"Database error"})", "application/json");
            return;
        }

        sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, email.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, password_hash.c_str(), -1, SQLITE_TRANSIENT);

        int rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);

        if (rc == SQLITE_CONSTRAINT) {
            res.status = 409; // Conflict
            res.set_content(R"({"error":"Email address already registered."})", "application/json");
            return;
        }
        
        res.status = 201;
        res.set_content(R"({"message":"Registration successful!"})", "application/json");
    });

    // POST /api/login
    svr.Post("/api/login", [](const httplib::Request& req, httplib::Response& res) {
        json j = json::parse(req.body);
        std::string email = j["email"];
        std::string role = j["role"];
        
        std::string table = (role == "admin") ? "admins" : "students";
        std::string sql = "SELECT * FROM " + table + " WHERE email = ?;";
        
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0) != SQLITE_OK) {
            res.status = 500;
            res.set_content(R"({"error":"Database error"})", "application/json");
            return;
        }

        sqlite3_bind_text(stmt, 1, email.c_str(), -1, SQLITE_STATIC);

        if (sqlite3_step(stmt) == SQLITE_ROW) {
            // User found, return their data (including hash)
            json user_data;
            user_data["id"] = sqlite3_column_int(stmt, 0);
            user_data["name"] = (const char*)sqlite3_column_text(stmt, 1);
            user_data["email"] = (const char*)sqlite3_column_text(stmt, 2);
            user_data["password_hash"] = (const char*)sqlite3_column_text(stmt, 3);
            sqlite3_finalize(stmt);
            res.status = 200;
            res.set_content(user_data.dump(), "application/json");
        } else {
            // User not found
            sqlite3_finalize(stmt);
            res.status = 404;
            res.set_content(R"({"error":"Invalid credentials"})", "application/json");
        }
    });

    // PUT /api/profile
    svr.Put("/api/profile", [](const httplib::Request& req, httplib::Response& res) {
        json j = json::parse(req.body);
        int user_id = j["user_id"];
        std::string name = j["name"];
        std::string email = j["email"];
        
        std::string sql;
        sqlite3_stmt* stmt;

        if (j.contains("password_hash")) {
            std::string password_hash = j["password_hash"];
            sql = "UPDATE students SET name = ?, email = ?, password = ? WHERE id = ?;";
            sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0);
            sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, email.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, password_hash.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(stmt, 4, user_id);
        } else {
            sql = "UPDATE students SET name = ?, email = ? WHERE id = ?;";
            sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0);
            sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, email.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(stmt, 3, user_id);
        }

        int rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);

        if (rc == SQLITE_CONSTRAINT) {
            res.status = 409; // Conflict
            res.set_content(R"({"error":"That email is already taken."})", "application/json");
            return;
        }

        res.status = 200;
        res.set_content(R"({"message":"Profile updated successfully"})", "application/json");
    });


    // === COMPLAINT ENDPOINTS ===

    // POST /api/complaints
    svr.Post("/api/complaints", [](const httplib::Request& req, httplib::Response& res) {
        try {
            json j = json::parse(req.body);
            std::string email = j["email"];
            
            int student_id = getStudentIdByEmail(email);
            if (student_id == -1) {
                res.status = 404;
                res.set_content(R"({"error":"Student not found"})", "application/json");
                return;
            }

            std::string sql = "INSERT INTO complaints (student_id, title, description, category, proof_path) VALUES (?, ?, ?, ?, ?);";
            sqlite3_stmt* stmt;
            
            if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0) != SQLITE_OK) {
                std::cerr << "SQL prepare error: " << sqlite3_errmsg(db) << std::endl;
                res.status = 500;
                res.set_content(R"({"error":"Database prepare error"})", "application/json");
                return;
            }

            sqlite3_bind_int(stmt, 1, student_id);
            sqlite3_bind_text(stmt, 2, j["title"].get<std::string>().c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, j["description"].get<std::string>().c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 4, j["category"].get<std::string>().c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 5, j["proof_path"].get<std::string>().c_str(), -1, SQLITE_TRANSIENT);
            
            int rc = sqlite3_step(stmt);
            sqlite3_finalize(stmt); 

            if (rc != SQLITE_DONE) {
                std::cerr << "Execution failed: " << sqlite3_errmsg(db) << std::endl;
                res.status = 500;
                res.set_content(R"({"error":"Database execution failed. Is it locked?"})", "application/json");
                return;
            }

            res.status = 201; // Created
            res.set_content(R"({"message":"Complaint filed successfully"})", "application/json");

        } catch (json::parse_error& e) {
            res.status = 400; // Bad Request
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    // GET /api/complaints
    svr.Get("/api/complaints", [](const httplib::Request& req, httplib::Response& res) {
        json j_complaints = json::array();
        sqlite3_stmt* stmt;
        std::string sql;

        if (req.has_param("email")) {
            // --- Student's view ---
            sql = R"(SELECT c.id, c.title, c.description, c.category, c.date_filed, c.status, c.admin_remark, c.proof_path 
                     FROM complaints c
                     JOIN students s ON c.student_id = s.id
                     WHERE s.email = ? ORDER BY c.date_filed DESC;)";
            
            sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0);
            sqlite3_bind_text(stmt, 1, req.get_param_value("email").c_str(), -1, SQLITE_STATIC);

        } else {
            // --- Admin's view (with filtering and search) ---
            sql = R"(SELECT c.id, s.name, s.email, c.title, c.description, c.category, c.date_filed, c.status, c.admin_remark, c.proof_path 
                     FROM complaints c
                     JOIN students s ON c.student_id = s.id
                     WHERE 1=1)";
            
            // Add filters
            if (req.has_param("status") && !req.get_param_value("status").empty()) {
                sql += " AND c.status = '" + req.get_param_value("status") + "'";
            }
            if (req.has_param("category") && !req.get_param_value("category").empty()) {
                sql += " AND c.category = '" + req.get_param_value("category") + "'";
            }

            // --- NEW: Add search logic ---
            if (req.has_param("search") && !req.get_param_value("search").empty()) {
                std::string search_term = req.get_param_value("search");
                // Basic sanitation (replace ' with '') to prevent SQL injection
                size_t pos = 0;
                while ((pos = search_term.find("'", pos)) != std::string::npos) {
                     search_term.replace(pos, 1, "''");
                     pos += 2;
                }
                sql += " AND (s.name LIKE '%" + search_term + "%' OR c.title LIKE '%" + search_term + "%')";
            }

            sql += " ORDER BY c.date_filed DESC;";
            sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0);
        }

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            json j_complaint;
            j_complaint["id"] = sqlite3_column_int(stmt, 0);

            if (req.has_param("email")) { // Student view
                j_complaint["title"] = (const char*)sqlite3_column_text(stmt, 1);
                j_complaint["description"] = (const char*)sqlite3_column_text(stmt, 2);
                j_complaint["category"] = (const char*)sqlite3_column_text(stmt, 3);
                j_complaint["date_filed"] = (const char*)sqlite3_column_text(stmt, 4);
                j_complaint["status"] = (const char*)sqlite3_column_text(stmt, 5);
                j_complaint["admin_remark"] = (const char*)sqlite3_column_text(stmt, 6);
                j_complaint["proof_path"] = (const char*)sqlite3_column_text(stmt, 7);
            } else { // Admin view
                j_complaint["student_name"] = (const char*)sqlite3_column_text(stmt, 1);
                j_complaint["student_email"] = (const char*)sqlite3_column_text(stmt, 2);
                j_complaint["title"] = (const char*)sqlite3_column_text(stmt, 3);
                j_complaint["description"] = (const char*)sqlite3_column_text(stmt, 4);
                j_complaint["category"] = (const char*)sqlite3_column_text(stmt, 5);
                j_complaint["date_filed"] = (const char*)sqlite3_column_text(stmt, 6);
                j_complaint["status"] = (const char*)sqlite3_column_text(stmt, 7);
                j_complaint["admin_remark"] = (const char*)sqlite3_column_text(stmt, 8);
                j_complaint["proof_path"] = (const char*)sqlite3_column_text(stmt, 9);
            }
            j_complaints.push_back(j_complaint);
        }
        sqlite3_finalize(stmt);
        res.set_content(j_complaints.dump(), "application/json");
    });

    // PUT /api/complaints/{id}
    svr.Put(R"(/api/complaints/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        std::string id = req.matches[1];
        try {
            json j = json::parse(req.body);
            std::string status = j["status"];
            std::string remark = j["admin_remark"];

            std::string sql = "UPDATE complaints SET status = ?, admin_remark = ? WHERE id = ?;";
            sqlite3_stmt* stmt;
            if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0) == SQLITE_OK) {
                sqlite3_bind_text(stmt, 1, status.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(stmt, 2, remark.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(stmt, 3, std::stoi(id));
                
                sqlite3_step(stmt);
            }
            sqlite3_finalize(stmt);

            res.set_content(R"({"message":"Complaint updated"})", "application/json");

        } catch (json::parse_error& e) {
            res.status = 400; // Bad Request
            res.set_content(R"({"error":"Invalid JSON"})", "application/json");
        }
    });

    // DELETE /api/complaints/{id}
    svr.Delete(R"(/api/complaints/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        std::string id = req.matches[1];
        
        if (!req.has_param("email")) {
            res.status = 401; // Unauthorized
            res.set_content(R"({"error":"Email required for deletion"})", "application/json");
            return;
        }
        std::string email = req.get_param_value("email");
        int student_id = getStudentIdByEmail(email);

        std::string sql = "DELETE FROM complaints WHERE id = ? AND student_id = ? AND status = 'Pending';";
        sqlite3_stmt* stmt;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, 0) == SQLITE_OK) {
            sqlite3_bind_int(stmt, 1, std::stoi(id));
            sqlite3_bind_int(stmt, 2, student_id);
            sqlite3_step(stmt);
        }
        sqlite3_finalize(stmt);

        if (sqlite3_changes(db) > 0) {
            res.set_content(R"({"message":"Complaint deleted"})", "application/json");
        } else {
            res.status = 403; // Forbidden
            res.set_content(R"({"error":"Delete failed. Not owner or not 'Pending'"})", "application/json");
        }
    });

    // GET /api/analytics
    svr.Get("/api/analytics", [](const httplib::Request& req, httplib::Response& res) {
        json j_analytics;
        sqlite3_stmt* stmt;

        // Total complaints
        sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM complaints;", -1, &stmt, 0);
        if (sqlite3_step(stmt) == SQLITE_ROW) j_analytics["total"] = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);

        // Resolved
        sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM complaints WHERE status = 'Resolved';", -1, &stmt, 0);
        if (sqlite3_step(stmt) == SQLITE_ROW) j_analytics["resolved"] = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);

        // Pending
        sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM complaints WHERE status = 'Pending';", -1, &stmt, 0);
        if (sqlite3_step(stmt) == SQLITE_ROW) j_analytics["pending"] = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);

        // In Progress
        sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM complaints WHERE status = 'In Progress';", -1, &stmt, 0);
        if (sqlite3_step(stmt) == SQLITE_ROW) j_analytics["in_progress"] = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);

        // Category stats
        j_analytics["category_stats"] = json::object();
        sqlite3_prepare_v2(db, "SELECT category, COUNT(*) FROM complaints GROUP BY category;", -1, &stmt, 0);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            std::string category = (const char*)sqlite3_column_text(stmt, 0);
            int count = sqlite3_column_int(stmt, 1);
            j_analytics["category_stats"][category] = count;
        }
        sqlite3_finalize(stmt);

        // Monthly trend
        j_analytics["monthly_trend"] = json::object();
        sqlite3_prepare_v2(db, "SELECT strftime('%Y-%m', date_filed) as month, COUNT(*) FROM complaints GROUP BY month ORDER BY month;", -1, &stmt, 0);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            std::string month = (const char*)sqlite3_column_text(stmt, 0);
            int count = sqlite3_column_int(stmt, 1);
            j_analytics["monthly_trend"][month] = count;
        }
        sqlite3_finalize(stmt);

        res.set_content(j_analytics.dump(), "application/json");
    });

    // --- Server Start ---
    std::cout << "C++ Backend server starting on http://localhost:8081" << std::endl;
    svr.listen("localhost", 8081);

    // Clean up
    sqlite3_close(db);
    return 0;
}