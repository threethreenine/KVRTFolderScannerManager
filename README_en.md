# KVRT Folder Scanner Manager

[English](./README_en.md) | [简体中文](./README.md)

## Features

- Uses Kaspersky's official `KVRT.exe` to run custom scans on specified folders.
- Supports **multiple JSON scan configuration files**. Select one configuration in the GUI to run a scan.
- Lets you **create, rename, delete, and save configurations** in the GUI.
- Each configuration stores its own KVRT executable path and list of folders to scan.
- **Configurable configuration directory**: manage multiple JSON configuration files in a directory of your choice.
- **Configurable log directory**: save this tool's log file for each scan to a directory of your choice.
- Lets you add or remove scan folders in the currently selected configuration.
- Supports scanning a single folder temporarily without changing the scan folders in the current configuration.
- Provides shortcuts to open the KVRT report directory and this tool's log directory.
- Does not include download monitoring, download-event adapters, or file-extension filtering rules.

## Requirements

- Windows 10 / Windows 11
- Python 3.10 or later (standard library only; no `pip install` required)
- `KVRT.exe` downloaded from an official Kaspersky source

Official download page: <https://www.kaspersky.com/downloads/free-virus-removal-tool>

## Run

```powershell
py -3 kvrt_folder_scanner_manager.py
```

After launching the application, follow these steps:

1. In the **Storage Locations** section, choose the configuration directory and log directory, then click **Apply Directory Settings**. The application will attempt to create the directories if they do not exist.
2. Select a configuration from the **Scan Configuration** drop-down list.
3. Click **Select KVRT.exe** to specify the KVRT executable.
4. Use **Add Folder / Remove Selected** to manage the scan folders in the current configuration.
5. Click **Save Changes** to save the current JSON configuration, or click **Scan Current Configuration** to start scanning.

Configuration management buttons:

- **New**: creates a separate JSON configuration. Its initial scan folder list is populated with the default folders.
- **Rename**: changes the name of the current configuration file without changing its contents.
- **Delete**: deletes the current configuration file. To prevent the configuration list from becoming empty, the application automatically creates `default.json` if the last configuration is deleted.
- **Save Changes**: writes the KVRT path and scan folders currently shown in the GUI to the selected JSON configuration.

When switching configurations or changing the configuration directory, the application checks for unsaved changes and asks whether to save them, discard them, or cancel the operation. The current configuration is saved automatically before a scan starts.

For better access to system folders, it is recommended that you run PowerShell or Windows Terminal as an administrator before launching the application.

## File Locations

On first launch, the application uses the following default directory structure:

```text
%LOCALAPPDATA%\KVRTFolderScannerManager\
├─ settings.json       # Stores the selected configuration and log directories
├─ configs\            # Default directory for multiple configuration files; can be changed in the GUI
│  └─ default.json
├─ jobs\               # KVRT custom scan scope lists
├─ logs\               # Default scan log directory; can be changed in the GUI
└─ KVRT_Data\          # KVRT data and scan reports
```

After you change the configuration directory or log directory, configuration files and logs are written to the respective locations you selected. The selected paths are recorded in `settings.json`. The `jobs` and `KVRT_Data` directories remain under the application's LocalAppData data directory.

### Migration from an Older Version

If the application detects the older file `%LOCALAPPDATA%\KVRTFolderScannerManager\config.json`, and the new configuration directory does not yet contain any JSON configuration files, it imports the KVRT path and scan folders from that file into `configs\default.json`. The old `config.json` is retained and is not deleted automatically.

## Scan Behavior and Safety

- Uses KVRT's custom folder-scan parameters: `-customonly -customlist`.
- The scan scope list is saved using UTF-8 with a BOM, with one folder path per line.
- Runs KVRT with `-silent`. Before the first scan, the application asks you to confirm the applicable KVRT license agreement, privacy policy, and KSN statement.
- **Does not pass the `-processlevel` argument.** The application does not instruct KVRT to automatically disinfect or delete detected objects. Refer to the KVRT report for scan results.
- Uses `-dontencrypt -details` to produce detailed, unencrypted report/trace output. The report directory is specified with `-d`.
- KVRT's custom scan operates on folders or folder lists and does not support filtering by file-extension masks. Therefore, all file types in the selected folders are scanned.
- This application provides on-demand scanning and is not a real-time protection solution.

## Important Reminder

Download the latest version of KVRT from Kaspersky's official website. Do not continue using an outdated scanner or outdated malware definitions. If a threat is detected, review the KVRT report and verify the affected files before deciding what action to take.
