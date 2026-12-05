# Novel Dispatch

Novel Dispatch (NDSP) is an innovative web application for fast creation of a HTTP file delivery and sharing system on Windows operating systems.

![NDSP preview](https://i.ibb.co/VYCwWj0f/Novel-Dispatch-preview.png) <!-- https://i.imgur.com/NPJ3Hy3.png -->


# Software features

- Map multiple local directories to web-shared buckets.

- User group-based access permission control.

- HTTP direct download or upload link sharing with tokens.

- HTML5-supported multi-threading block-based file uploads.

- UI text, background and color scheme customization.

- API development interface.


# Operate environment

- Windows 10 and above.

- Internet Information Services (IIS) 10.0 with ASP.NET 4.5 and above.


# Installation

Novel Dispatch (NDSP) minimalism deployment instructions

We understand that it might be difficult to get started with a brand new server application, so please follow the essential steps below if you wish to make the application usable in the shortest time.

1. Enable the Internet Information Services (IIS) feature in your Windows operating system. Be sure to enable ASP.NET (Version 4.5) features in the process.

2. Place "default.aspx" in the "C:\inetpub\wwwroot" directory and delete other default files in this directory.

3. Create a directory "C:\ProgramData\Novel Dispatch" and place "config.txt" and "push.html" into this directory.

4. Use Notepad to edit the newly created "config.txt" and replace "D:\" and "E:\" with different paths that eventually exist on the server, for sharing with the users on the network.

Your application should now work by accessing "http://127.0.0.1", and the default login is "admin/admin".

Please note that:

- NDSP permission control is independent of the Windows operating system. For all shared directories, you need to grant access permissions to the "IIS_IUSRS" user group on the Windows operating system side if there is no permission by default.

- NDSP uses the form of user groups for permission control. It is not intended to have too many user groups. If you need an independent user management system, you should create a third-party application with the access to the NDSP API.

- NDSP does not have a built-in file upload client. But we have provided a demo client page "push.html", which also can be used in production environments, for user references.

- You may need to increase the number of working threads in the ASP.NET application pool in IIS settings.


# Changelog

**7.1.3 (2026-12-05)**

1. Google AI-powered quality and security improvements to server-side uploading code.

---

**7.1.2 (2025-01-12)**

1. Fixed an issue where files containing single quotes in their filenames could not be deleted.

---

**7.1.1 (2022-11-18)**

1. Fixed an issue where spaces in shared directory paths were not properly escaped.

---

**7.1.0 (2022-06-20)**

1. Improved the design of server-side upload handling.

---

**7.0.0 (2022-01-01)**

Novel Dispatch (NDSP) enhances the Windows file-sharing experience with a brand-new architecture and design philosophy.

Our in-house, next-generation zero-install HTTP-based C->S peer-to-peer upload protocol supports multi-threaded concurrent transfers while retaining resumable uploads. This boosts transfer efficiency under poor network conditions and simplifies the upload workflow.

NDSP now features a standalone configuration file and provides essential role-based access control (RBAC) through user groups.

---

**6.0.0 (2021-11-01)**

Custom build for OurCloud.

---

**5.1.1 (2021-02-07)**

1. Expanded the valid range and key length of AES keys for tokens to improve overall system security.

---

**5.1.0 (2020-11-14)**

1. Upgraded the Push protocol to V6.

2. Added custom token parameter support, including `Token`, `cKey`, and `vkey`.

3. Minor code optimizations.

---

**5.0.2 (2020-10-01)**

1. Blocked remote download servers from 115 Cloud.

---

**5.0.1 (2020-07-14)**

1. Fixed a UI layout issue caused by excessively long filenames.

---

**5.0.0 (2020-06-17)**

1. Upgraded the Push protocol to V5 for better compatibility and standardization.

2. Added support for administrators to customize the token prefix (IV).

3. Minor code optimizations.

---

**4.3.0 (2020-05-10)**

1. Refactored file deletion to use AJAX.

2. Added additional logging entries.

3. Minor code optimizations.

---

**4.2.4 (2020-05-09)**

1. Added support for blocking Tencent bots from accessing the ASP Share service.

2. Fixed minor code issues.

---

**4.2.2 (2020-03-19)**

1. Fixed an issue where substring matching for user IP addresses failed to work.

---

**4.2.1 (2020-03-18)**

1. Added request logging to track user activity.

2. Added support for multiple IP addresses and substring matching in user IP binding.

3. Added support for generating file list pages in plain-text link format.

4. Fixed a rare case where generated tokens could not be recognized.
