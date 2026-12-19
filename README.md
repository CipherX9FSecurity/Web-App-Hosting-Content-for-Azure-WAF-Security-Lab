# Azure WAF Security Lab

A Python Flask-based web application designed for **Azure Application Gateway WAF v2, Azure SQL Database, User-Assigned Managed Identity, and Microsoft Sentinel** security testing and monitoring.

## Features

- User Registration and Login
- Dashboard and User Session Management
- Contact Form and Feedback Submission
- Search and Records Management
- Azure SQL Database Integration
- Managed Identity Authentication
- Security Event Logging
- Input Validation and CSRF Protection
- HTTP Security Headers
- Application Gateway Trace ID and Client IP Logging

## Architecture

```text
             User / Browser
                   |
                  HTTPS
                   |
                   v
       Azure Application Gateway
                WAF v2
                   |
                   v
          Azure App Service
           (Python Flask)
                   |
          +--------+--------+
          |                 |
          v                 v
     Azure SQL DB      JSON Application
       Database         Security Logs
                            |
                            v
                  Log Analytics Workspace
                            |
                            v
                   Microsoft Sentinel
```

## Technologies Used

- Python / Flask
- Azure App Service
- Azure Application Gateway WAF v2
- Azure SQL Database
- Azure User-Assigned Managed Identity
- Azure Identity SDK
- Microsoft Sentinel
- Log Analytics Workspace

## Web Page GUI
<img width="1070" height="510" alt="3" src="https://github.com/user-attachments/assets/025858e9-e7f3-4acd-a7aa-6871a8085245" />
<img width="1080" height="480" alt="4" src="https://github.com/user-attachments/assets/d9accf89-b877-4727-9358-9abc582dd25c" />
<img width="1073" height="451" alt="5" src="https://github.com/user-attachments/assets/9b875132-c1fb-4c61-8093-cc4312943f63" />
<img width="653" height="93" alt="6" src="https://github.com/user-attachments/assets/06461ed9-cab8-4a1a-8fb6-7b58252e753c" />
<img width="1106" height="318" alt="1 1" src="https://github.com/user-attachments/assets/eb5375b6-7353-407a-bc53-fd1e7e2f3845" />
<img width="1074" height="377" alt="2" src="https://github.com/user-attachments/assets/6c2354bd-8b77-4aff-a29c-977cec51e97b" />
