# Macro Analyser
# Looks for mouse macros and macro programs during a screenshare.
# It only reads. It changes no settings and uploads nothing.
# https://github.com/y6wlol/MacroAnalyser

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$findings = New-Object System.Collections.Generic.List[object]
$checks = New-Object System.Collections.Generic.List[object]
$tempFolder = Join-Path ([IO.Path]::GetTempPath()) ('MacroAnalyser_' + [Guid]::NewGuid().ToString('N'))

$levels = @(
    @{ Name = 'Macro running now'; Color = 'Red' }
    @{ Name = 'Macro on a button'; Color = 'Red' }
    @{ Name = 'Deleted macro recovered'; Color = 'Red' }
    @{ Name = 'Deleted or renamed file'; Color = 'Red' }
    @{ Name = 'Macro saved, not on a button'; Color = 'Yellow' }
    @{ Name = 'Macro script on this PC'; Color = 'Yellow' }
    @{ Name = 'Macro program on this PC'; Color = 'Yellow' }
    @{ Name = 'Check by hand'; Color = 'Yellow' }
)

$nativeCode = @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace MacroAnalyser
{
    // winsqlite3.dll ships with Windows 10 and 11.
    public static class Sqlite
    {
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern int sqlite3_open_v2(byte[] file, out IntPtr db, int flags, IntPtr vfs);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern int sqlite3_close(IntPtr db);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int length, out IntPtr statement, IntPtr tail);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern int sqlite3_step(IntPtr statement);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern int sqlite3_finalize(IntPtr statement);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern int sqlite3_column_count(IntPtr statement);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern IntPtr sqlite3_column_name(IntPtr statement, int column);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern IntPtr sqlite3_column_blob(IntPtr statement, int column);
        [DllImport("winsqlite3", CallingConvention = CallingConvention.StdCall)]
        static extern int sqlite3_column_bytes(IntPtr statement, int column);

        static byte[] Utf8(string text) { return Encoding.UTF8.GetBytes(text + "\0"); }

        public static List<Dictionary<string, string>> Query(string path, string sql)
        {
            IntPtr db, statement;
            List<Dictionary<string, string>> rows = new List<Dictionary<string, string>>();
            int code = sqlite3_open_v2(Utf8(path), out db, 2, IntPtr.Zero);
            if (code != 0) { sqlite3_close(db); throw new IOException("SQLite open error " + code); }
            try
            {
                code = sqlite3_prepare_v2(db, Utf8(sql), -1, out statement, IntPtr.Zero);
                if (code != 0) throw new IOException("SQLite query error " + code);
                while ((code = sqlite3_step(statement)) == 100)
                {
                    Dictionary<string, string> row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    int count = sqlite3_column_count(statement);
                    for (int i = 0; i < count; i++)
                    {
                        string name = Marshal.PtrToStringAnsi(sqlite3_column_name(statement, i));
                        IntPtr data = sqlite3_column_blob(statement, i);
                        byte[] bytes = new byte[sqlite3_column_bytes(statement, i)];
                        if (bytes.Length > 0) Marshal.Copy(data, bytes, 0, bytes.Length);
                        row[name] = Encoding.UTF8.GetString(bytes);
                    }
                    rows.Add(row);
                }
                sqlite3_finalize(statement);
                if (code != 101) throw new IOException("SQLite read error " + code);
            }
            finally { sqlite3_close(db); }
            return rows;
        }

        // File offsets in a write-ahead log where a save was completed.
        public static List<long> CommitEnds(string walPath)
        {
            List<long> ends = new List<long>();
            byte[] wal = File.ReadAllBytes(walPath);
            if (wal.Length < 32) return ends;
            int pageSize = (wal[8] << 24) | (wal[9] << 16) | (wal[10] << 8) | wal[11];
            if (pageSize < 512 || pageSize > 65536) return ends;
            int frame = pageSize + 24;
            for (int at = 32; at + frame <= wal.Length; at += frame)
            {
                for (int i = 0; i < 8; i++) if (wal[at + 8 + i] != wal[16 + i]) return ends;
                if (wal[at + 4] != 0 || wal[at + 5] != 0 || wal[at + 6] != 0 || wal[at + 7] != 0) ends.Add(at + frame);
            }
            return ends;
        }
    }

    public static class WriteLog
    {
        // Older saves left behind after the log started over. Each is written out as its own database.
        public static List<string> OldVersions(string walPath, string dbPath, string prefix)
        {
            List<string> files = new List<string>();
            byte[] wal = File.ReadAllBytes(walPath), original = File.ReadAllBytes(dbPath);
            if (wal.Length < 32 || original.Length < 100) return files;
            int pageSize = (wal[8] << 24) | (wal[9] << 16) | (wal[10] << 8) | wal[11];
            if (pageSize < 512 || pageSize > 65536) return files;
            byte[] database = null;
            long salt = 0, current = BitConverter.ToInt64(wal, 16);
            for (int at = 32; at + pageSize + 24 <= wal.Length; at += pageSize + 24)
            {
                long frameSalt = BitConverter.ToInt64(wal, at + 8);
                if (frameSalt == current) continue;
                if (database == null || frameSalt != salt) { database = (byte[])original.Clone(); salt = frameSalt; }
                long page = ((long)wal[at] << 24) | ((long)wal[at + 1] << 16) | ((long)wal[at + 2] << 8) | wal[at + 3];
                long pages = ((long)wal[at + 4] << 24) | ((long)wal[at + 5] << 16) | ((long)wal[at + 6] << 8) | wal[at + 7];
                if (page < 1 || page > 100000) continue;
                if (page * pageSize > database.Length) Array.Resize(ref database, (int)(page * pageSize));
                Array.Copy(wal, at + 24, database, (page - 1) * pageSize, pageSize);
                if (pages == 0 || pages * pageSize > database.Length) continue;
                byte[] copy = new byte[pages * pageSize];
                Array.Copy(database, copy, copy.Length);
                copy[18] = 1;
                copy[19] = 1;
                string file = prefix + files.Count + ".db";
                File.WriteAllBytes(file, copy);
                files.Add(file);
            }
            return files;
        }
    }

    public static class Files
    {
        public static void CopyShared(string from, string to, long length)
        {
            using (FileStream input = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (FileStream output = File.Create(to))
            {
                byte[] buffer = new byte[65536];
                long left = length < 0 ? long.MaxValue : length;
                int read;
                while (left > 0 && (read = input.Read(buffer, 0, (int)Math.Min(buffer.Length, left))) > 0)
                {
                    output.Write(buffer, 0, read);
                    left -= read;
                }
            }
        }

        public static string ReadLatin1(string path)
        {
            using (FileStream input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader reader = new StreamReader(input, Encoding.GetEncoding(28591), false))
                return reader.ReadToEnd();
        }

        public static string FromLatin1(string text)
        {
            return Encoding.UTF8.GetString(Encoding.GetEncoding(28591).GetBytes(text));
        }

        public static bool Contains(string path, byte[] needle)
        {
            byte[] data;
            using (FileStream input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                data = new byte[Math.Min(input.Length, 8 * 1024 * 1024)];
                int have = 0, read;
                while (have < data.Length && (read = input.Read(data, have, data.Length - have)) > 0) have += read;
            }
            for (int at = Array.IndexOf(data, needle[0]); at >= 0 && at + needle.Length <= data.Length; at = Array.IndexOf(data, needle[0], at + 1))
            {
                int i = 1;
                while (i < needle.Length && data[at + i] == needle[i]) i++;
                if (i == needle.Length) return true;
            }
            return false;
        }

        public static bool TimedOut;

        public static List<string> Find(string[] roots, Regex names, HashSet<string> skipFolders, DateTime deadline)
        {
            ConcurrentBag<string> found = new ConcurrentBag<string>();
            ConcurrentStack<string> folders = new ConcurrentStack<string>();
            for (int i = roots.Length - 1; i >= 0; i--) folders.Push(roots[i]);
            int open = roots.Length;
            Task[] workers = new Task[8];
            for (int i = 0; i < workers.Length; i++)
            {
                workers[i] = Task.Factory.StartNew(delegate
                {
                    string path;
                    while (Thread.VolatileRead(ref open) > 0)
                    {
                        if (DateTime.UtcNow > deadline) { TimedOut = true; return; }
                        if (!folders.TryPop(out path)) { Thread.Sleep(1); continue; }
                        try
                        {
                            foreach (FileSystemInfo item in new DirectoryInfo(path).EnumerateFileSystemInfos())
                            {
                                if ((item.Attributes & FileAttributes.Directory) == 0) { if (names.IsMatch(item.Name)) found.Add(item.FullName); continue; }
                                if ((item.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                                if (skipFolders.Contains(item.Name) || skipFolders.Contains(item.FullName)) continue;
                                Interlocked.Increment(ref open);
                                folders.Push(item.FullName);
                            }
                        }
                        catch (UnauthorizedAccessException) { }
                        catch (IOException) { }
                        finally { Interlocked.Decrement(ref open); }
                    }
                }, TaskCreationOptions.LongRunning);
            }
            Task.WaitAll(workers);
            return new List<string>(found);
        }

        [DllImport("kernel32", CharSet = CharSet.Unicode)]
        static extern IntPtr LoadLibraryExW(string file, IntPtr zero, int flags);
        [DllImport("kernel32")]
        static extern bool FreeLibrary(IntPtr module);
        [DllImport("kernel32", CharSet = CharSet.Unicode)]
        static extern IntPtr FindResourceW(IntPtr module, string name, IntPtr type);
        [DllImport("kernel32", CharSet = CharSet.Unicode)]
        static extern IntPtr FindResourceW(IntPtr module, IntPtr name, IntPtr type);
        [DllImport("kernel32")]
        static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
        [DllImport("kernel32")]
        static extern IntPtr LockResource(IntPtr data);
        [DllImport("kernel32")]
        static extern int SizeofResource(IntPtr module, IntPtr resource);

        // Compiled AutoHotkey programs keep the script as a resource.
        public static string AutoHotkeyScript(string exe)
        {
            IntPtr module = LoadLibraryExW(exe, IntPtr.Zero, 2);
            if (module == IntPtr.Zero) return null;
            try
            {
                IntPtr resource = FindResourceW(module, ">AUTOHOTKEY SCRIPT<", (IntPtr)10);
                if (resource == IntPtr.Zero) resource = FindResourceW(module, ">AHK WITH ICON<", (IntPtr)10);
                if (resource == IntPtr.Zero) resource = FindResourceW(module, (IntPtr)1, (IntPtr)10);
                if (resource == IntPtr.Zero) return null;
                byte[] bytes = new byte[SizeofResource(module, resource)];
                Marshal.Copy(LockResource(LoadResource(module, resource)), bytes, 0, bytes.Length);
                return Encoding.UTF8.GetString(bytes);
            }
            finally { FreeLibrary(module); }
        }

        public static bool IsAutoIt(string exe)
        {
            IntPtr module = LoadLibraryExW(exe, IntPtr.Zero, 2);
            if (module == IntPtr.Zero) return false;
            bool found = FindResourceW(module, "SCRIPT", (IntPtr)10) != IntPtr.Zero;
            FreeLibrary(module);
            return found && Contains(exe, Encoding.ASCII.GetBytes("AU3!EA0"));
        }
    }

    public class WindowInfo
    {
        public string Class;
        public string Title;
        public int ProcessId;
    }

    public static class Desktop
    {
        delegate bool EnumProc(IntPtr window, IntPtr data);
        [DllImport("user32")]
        static extern bool EnumWindows(EnumProc callback, IntPtr data);
        [DllImport("user32", CharSet = CharSet.Unicode)]
        static extern int GetClassNameW(IntPtr window, StringBuilder text, int length);
        [DllImport("user32", CharSet = CharSet.Unicode)]
        static extern int InternalGetWindowText(IntPtr window, StringBuilder text, int length);
        [DllImport("user32")]
        static extern int GetWindowThreadProcessId(IntPtr window, out int process);
        [DllImport("kernel32")]
        static extern IntPtr OpenProcess(int access, bool inherit, int process);
        [DllImport("kernel32")]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32", CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageNameW(IntPtr process, int flags, StringBuilder text, ref int length);

        public static List<WindowInfo> Windows()
        {
            List<WindowInfo> windows = new List<WindowInfo>();
            EnumWindows(delegate(IntPtr window, IntPtr data)
            {
                WindowInfo info = new WindowInfo();
                StringBuilder text = new StringBuilder(260);
                GetClassNameW(window, text, text.Capacity);
                info.Class = text.ToString();
                text = new StringBuilder(1024);
                InternalGetWindowText(window, text, text.Capacity);
                info.Title = text.ToString();
                GetWindowThreadProcessId(window, out info.ProcessId);
                windows.Add(info);
                return true;
            }, IntPtr.Zero);
            return windows;
        }

        public static string ProcessPath(int id)
        {
            IntPtr process = OpenProcess(0x1000, false, id);
            if (process == IntPtr.Zero) return null;
            StringBuilder text = new StringBuilder(1024);
            int length = text.Capacity;
            bool ok = QueryFullProcessImageNameW(process, 0, text, ref length);
            CloseHandle(process);
            return ok ? text.ToString() : null;
        }
    }

    // Text left in the memory of the player's own mouse software.
    public static class Memory
    {
        [StructLayout(LayoutKind.Sequential)]
        struct Region { public IntPtr Base, AllocationBase; public int AllocationProtect; public IntPtr Size; public int State, Protect, Type; }

        [DllImport("kernel32")]
        static extern IntPtr OpenProcess(int access, bool inherit, int process);
        [DllImport("kernel32")]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32")]
        static extern IntPtr VirtualQueryEx(IntPtr process, IntPtr address, out Region region, IntPtr size);
        [DllImport("kernel32")]
        static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] buffer, IntPtr size, out IntPtr read);

        // Every JSON value stored under the key, with the text around it.
        public static List<string[]> Values(int processId, string[] keys, int limit)
        {
            List<string[]> found = new List<string[]>();
            HashSet<string> seen = new HashSet<string>();
            IntPtr process = OpenProcess(0x410, false, processId);
            if (process == IntPtr.Zero) return found;
            Encoding latin = Encoding.GetEncoding(28591);
            byte[] buffer = new byte[4 * 1024 * 1024];
            const int overlap = 64 * 1024;
            Region region;
            long address = 0;
            while (VirtualQueryEx(process, new IntPtr(address), out region, new IntPtr(Marshal.SizeOf(typeof(Region)))) != IntPtr.Zero && found.Count < limit)
            {
                long start = region.Base.ToInt64(), size = region.Size.ToInt64();
                if (size <= 0) break;
                if (region.State == 0x1000 && region.Type == 0x20000 && (region.Protect & 0x66) != 0 && (region.Protect & 0x100) == 0)
                {
                    for (long at = 0; at < size; at += buffer.Length - overlap)
                    {
                        IntPtr read;
                        long want = Math.Min(buffer.Length, size - at);
                        ReadProcessMemory(process, new IntPtr(start + at), buffer, new IntPtr(want), out read);
                        if (read.ToInt64() < 16) continue;
                        string text = latin.GetString(buffer, 0, (int)read.ToInt64());
                        foreach (string key in keys)
                        {
                            for (int hit = text.IndexOf(key, StringComparison.Ordinal); hit >= 0 && found.Count < limit; hit = text.IndexOf(key, hit + key.Length, StringComparison.Ordinal))
                            {
                                int open = hit + key.Length;
                                while (open < text.Length && (text[open] == ':' || text[open] == ' ' || text[open] == '\n' || text[open] == '\r')) open++;
                                int end = Close(text, open);
                                if (end < 0) continue;
                                string value = text.Substring(open, end - open);
                                string before = text.Substring(Math.Max(0, hit - 600), hit - Math.Max(0, hit - 600));
                                string after = text.Substring(end, Math.Min(300, text.Length - end));
                                if (value.Length > 20 && seen.Add(before + value + after)) found.Add(new string[] { before, value, after });
                            }
                        }
                    }
                }
                address = start + size;
            }
            CloseHandle(process);
            return found;
        }

        static int Close(string text, int open)
        {
            if (open >= text.Length || (text[open] != '{' && text[open] != '[')) return -1;
            int depth = 0;
            bool quoted = false;
            for (int i = open; i < text.Length && i < open + 60000; i++)
            {
                char c = text[i];
                if (c == 0) return -1;
                if (quoted) { if (c == '\\') i++; else if (c == '"') quoted = false; }
                else if (c == '"') quoted = true;
                else if (c == '{' || c == '[') depth++;
                else if ((c == '}' || c == ']') && --depth == 0) return i + 1;
            }
            return -1;
        }
    }

    public static class Traces
    {
        [DllImport("ntdll")]
        static extern int RtlGetCompressionWorkSpaceSize(ushort format, out int work, out int fragment);
        [DllImport("ntdll")]
        static extern int RtlDecompressBufferEx(ushort format, byte[] output, int outputSize, byte[] input, int inputSize, out int written, byte[] work);

        // Windows text in a binary file, at either alignment.
        public static List<string> Text(byte[] data, Regex pattern)
        {
            List<string> found = new List<string>();
            for (int shift = 0; shift < 2; shift++)
                foreach (Match match in pattern.Matches(Encoding.Unicode.GetString(data, shift, (data.Length - shift) / 2 * 2)))
                    if (!found.Contains(match.Value)) found.Add(match.Value);
            return found;
        }

        // Whole file paths ending in one of the extensions.
        public static List<string> Paths(byte[] data, string[] extensions)
        {
            List<string> found = new List<string>();
            for (int shift = 0; shift < 2; shift++)
            {
                string text = Encoding.Unicode.GetString(data, shift, (data.Length - shift) / 2 * 2);
                for (int hit = text.IndexOf('.'); hit >= 0; hit = text.IndexOf('.', hit + 1))
                {
                    foreach (string extension in extensions)
                    {
                        int end = hit + extension.Length, start = hit;
                        if (end > text.Length || string.Compare(text, hit, extension, 0, extension.Length, StringComparison.OrdinalIgnoreCase) != 0) continue;
                        if (end < text.Length && char.IsLetterOrDigit(text[end])) continue;
                        while (start > 0 && hit - start < 260 && text[start - 1] >= ' ' && text[start - 1] < 0xFFF0 && "<>|?*\"".IndexOf(text[start - 1]) < 0) start--;
                        string path = text.Substring(start, end - start);
                        int root = path.LastIndexOf(":\\", StringComparison.Ordinal);
                        if (root > 0) path = path.Substring(root - 1);
                        if (path.Length > extension.Length && !found.Contains(path)) found.Add(path);
                    }
                }
            }
            return found;
        }

        public static byte[] Prefetch(byte[] data)
        {
            if (data.Length < 8 || data[0] != 'M' || data[1] != 'A' || data[2] != 'M') return data;
            int work, fragment, written;
            if (RtlGetCompressionWorkSpaceSize(4, out work, out fragment) != 0) return null;
            byte[] output = new byte[BitConverter.ToInt32(data, 4)], input = new byte[data.Length - 8];
            Array.Copy(data, 8, input, 0, input.Length);
            return RtlDecompressBufferEx(4, output, output.Length, input, input.Length, out written, new byte[work]) == 0 ? output : null;
        }
    }

    public class HidInfo
    {
        public string Path;
        public int Vendor, Product, UsagePage, Usage, InputLength, OutputLength, FeatureLength;
        public string Name;
    }

    public class HidDevice : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        struct Attributes { public int Size; public ushort Vendor, Product, Version; }

        [DllImport("hid")]
        static extern void HidD_GetHidGuid(out Guid guid);
        [DllImport("hid")]
        static extern bool HidD_GetAttributes(SafeFileHandle device, ref Attributes attributes);
        [DllImport("hid")]
        static extern bool HidD_GetPreparsedData(SafeFileHandle device, out IntPtr data);
        [DllImport("hid")]
        static extern bool HidD_FreePreparsedData(IntPtr data);
        [DllImport("hid")]
        static extern int HidP_GetCaps(IntPtr data, byte[] caps);
        [DllImport("hid")]
        static extern bool HidD_GetProductString(SafeFileHandle device, byte[] text, int length);
        [DllImport("hid", SetLastError = true)]
        static extern bool HidD_SetFeature(SafeFileHandle device, byte[] report, int length);
        [DllImport("hid", SetLastError = true)]
        static extern bool HidD_GetFeature(SafeFileHandle device, byte[] report, int length);
        [DllImport("setupapi", CharSet = CharSet.Unicode)]
        static extern IntPtr SetupDiGetClassDevsW(ref Guid guid, IntPtr enumerator, IntPtr parent, int flags);
        [DllImport("setupapi")]
        static extern bool SetupDiEnumDeviceInterfaces(IntPtr set, IntPtr device, ref Guid guid, int index, byte[] data);
        [DllImport("setupapi", CharSet = CharSet.Unicode)]
        static extern bool SetupDiGetDeviceInterfaceDetailW(IntPtr set, byte[] data, IntPtr detail, int size, out int needed, IntPtr device);
        [DllImport("setupapi")]
        static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, int share, IntPtr security, int mode, int flags, IntPtr template);

        public static List<HidInfo> List()
        {
            List<HidInfo> devices = new List<HidInfo>();
            Guid guid;
            HidD_GetHidGuid(out guid);
            IntPtr set = SetupDiGetClassDevsW(ref guid, IntPtr.Zero, IntPtr.Zero, 0x12);
            for (int i = 0; ; i++)
            {
                byte[] data = new byte[IntPtr.Size == 8 ? 32 : 28];
                data[0] = (byte)data.Length;
                if (!SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref guid, i, data)) break;
                int size;
                SetupDiGetDeviceInterfaceDetailW(set, data, IntPtr.Zero, 0, out size, IntPtr.Zero);
                IntPtr detail = Marshal.AllocHGlobal(size);
                Marshal.WriteInt32(detail, IntPtr.Size == 8 ? 8 : 6);
                string path = SetupDiGetDeviceInterfaceDetailW(set, data, detail, size, out size, IntPtr.Zero)
                    ? Marshal.PtrToStringUni(new IntPtr(detail.ToInt64() + 4)) : null;
                Marshal.FreeHGlobal(detail);
                HidInfo info = path == null ? null : Describe(path);
                if (info != null) devices.Add(info);
            }
            SetupDiDestroyDeviceInfoList(set);
            return devices;
        }

        public static HidInfo Describe(string path)
        {
            using (SafeFileHandle handle = CreateFileW(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (handle.IsInvalid) return null;
                Attributes attributes = new Attributes();
                attributes.Size = 12;
                IntPtr data;
                if (!HidD_GetAttributes(handle, ref attributes) || !HidD_GetPreparsedData(handle, out data)) return null;
                byte[] caps = new byte[64];
                HidP_GetCaps(data, caps);
                HidD_FreePreparsedData(data);
                byte[] text = new byte[252];
                HidInfo info = new HidInfo();
                info.Path = path;
                info.Vendor = attributes.Vendor;
                info.Product = attributes.Product;
                info.Usage = BitConverter.ToUInt16(caps, 0);
                info.UsagePage = BitConverter.ToUInt16(caps, 2);
                info.InputLength = BitConverter.ToUInt16(caps, 4);
                info.OutputLength = BitConverter.ToUInt16(caps, 6);
                info.FeatureLength = BitConverter.ToUInt16(caps, 8);
                info.Name = HidD_GetProductString(handle, text, text.Length) ? Encoding.Unicode.GetString(text).Split('\0')[0].Trim() : "";
                return info;
            }
        }

        readonly SafeFileHandle handle;
        readonly HidInfo info;
        FileStream stream;
        byte[] buffer;
        Task<int> pending;

        public HidDevice(HidInfo device, bool reports)
        {
            info = device;
            handle = CreateFileW(device.Path, 0xC0000000, 3, IntPtr.Zero, 3, reports ? 0x40000000 : 0, IntPtr.Zero);
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (reports) stream = new FileStream(handle, FileAccess.ReadWrite, Math.Max(device.InputLength, 1), true);
        }

        public byte[] GetFeature(byte report, int length)
        {
            byte[] data = new byte[Math.Max(length, info.FeatureLength)];
            data[0] = report;
            if (!HidD_GetFeature(handle, data, data.Length)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return data;
        }

        public void SetFeature(byte[] report)
        {
            byte[] data = new byte[Math.Max(report.Length, info.FeatureLength)];
            Array.Copy(report, data, report.Length);
            if (!HidD_SetFeature(handle, data, data.Length)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        // Logitech HID++ 2.0 request. Returns the 16 byte reply, or null.
        public byte[] Ask(byte device, byte feature, byte function, byte[] parameters, int timeout)
        {
            byte[] request = new byte[20];
            request[0] = 0x11;
            request[1] = device;
            request[2] = feature;
            request[3] = (byte)(function << 4 | 0x0B);
            Array.Copy(parameters, 0, request, 4, parameters.Length);
            try { stream.Write(request, 0, 20); stream.Flush(); }
            catch (IOException) { return null; }
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeout)
            {
                if (pending == null) { buffer = new byte[info.InputLength]; pending = stream.ReadAsync(buffer, 0, buffer.Length); }
                try { if (!pending.Wait((int)Math.Max(1, timeout - watch.ElapsedMilliseconds))) return null; }
                catch (AggregateException) { pending = null; return null; }
                byte[] reply = buffer;
                pending = null;
                if (reply[1] != device) continue;
                if (reply[2] == 0xFF && reply[3] == feature && reply[4] == request[3]) return null;
                if (reply[2] != feature || reply[3] != request[3]) continue;
                byte[] result = new byte[16];
                Array.Copy(reply, 4, result, 0, 16);
                return result;
            }
            return null;
        }

        public void Dispose()
        {
            if (stream != null) stream.Dispose();
            handle.Dispose();
        }
    }

    public class FileRecord
    {
        public string Name;
        public string Folder;
        public DateTime Time;
        public uint Reason;
        public byte[] Content;
    }

    // Needs administrator rights.
    public static class Volume
    {
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, int share, IntPtr security, int mode, int flags, IntPtr template);
        [DllImport("kernel32", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] input, int inputSize, byte[] output, int outputSize, out int returned, IntPtr overlapped);
        [DllImport("kernel32", SetLastError = true)]
        static extern SafeFileHandle OpenFileById(SafeFileHandle volume, byte[] id, uint access, int share, IntPtr security, int flags);
        [DllImport("kernel32", CharSet = CharSet.Unicode)]
        static extern int GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder text, int length, int flags);

        static SafeFileHandle Open(string drive)
        {
            SafeFileHandle volume = CreateFileW("\\\\.\\" + drive, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (volume.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            return volume;
        }

        static string FolderPath(SafeFileHandle volume, long id, Dictionary<long, string> known)
        {
            string path;
            if (known.TryGetValue(id, out path)) return path;
            byte[] descriptor = new byte[24];
            BitConverter.GetBytes(24).CopyTo(descriptor, 0);
            BitConverter.GetBytes(id).CopyTo(descriptor, 8);
            using (SafeFileHandle folder = OpenFileById(volume, descriptor, 0x80, 7, IntPtr.Zero, 0x02000000))
            {
                if (!folder.IsInvalid)
                {
                    StringBuilder text = new StringBuilder(1024);
                    GetFinalPathNameByHandleW(folder, text, text.Capacity, 0);
                    path = text.ToString();
                    if (path.StartsWith("\\\\?\\")) path = path.Substring(4);
                }
            }
            known[id] = path;
            return path;
        }

        static void Parse(byte[] data, int length, Regex names, SafeFileHandle volume, Dictionary<long, string> known, List<FileRecord> found)
        {
            for (int at = 8; at + 60 <= length; )
            {
                int size = BitConverter.ToInt32(data, at);
                if (size <= 0) break;
                string name = Encoding.Unicode.GetString(data, at + BitConverter.ToUInt16(data, at + 58), BitConverter.ToUInt16(data, at + 56));
                if (names.IsMatch(name))
                {
                    FileRecord record = new FileRecord();
                    record.Name = name;
                    long time = BitConverter.ToInt64(data, at + 32);
                    record.Time = time > 0 ? DateTime.FromFileTime(time) : DateTime.MinValue;
                    record.Reason = BitConverter.ToUInt32(data, at + 40);
                    record.Folder = FolderPath(volume, BitConverter.ToInt64(data, at + 16), known);
                    found.Add(record);
                }
                at += size;
            }
        }

        // Every file name on the drive.
        public static List<FileRecord> AllFiles(string drive, Regex names)
        {
            List<FileRecord> found = new List<FileRecord>();
            Dictionary<long, string> known = new Dictionary<long, string>();
            using (SafeFileHandle volume = Open(drive))
            {
                byte[] input = new byte[24], output = new byte[1 << 20];
                BitConverter.GetBytes(long.MaxValue).CopyTo(input, 16);
                int returned;
                while (DeviceIoControl(volume, 0x900B3, input, input.Length, output, output.Length, out returned, IntPtr.Zero) && returned > 8)
                {
                    Parse(output, returned, names, volume, known, found);
                    Array.Copy(output, 0, input, 0, 8);
                }
            }
            return found;
        }

        [DllImport("kernel32", SetLastError = true)]
        static extern bool SetFilePointerEx(SafeFileHandle file, long distance, out long position, int method);
        [DllImport("kernel32", SetLastError = true)]
        static extern bool ReadFile(SafeFileHandle file, byte[] buffer, int count, out int read, IntPtr overlapped);

        static SafeFileHandle raw;
        static long rawStart;

        static bool ReadAt(long offset, byte[] buffer, int count)
        {
            long position;
            int read;
            return SetFilePointerEx(raw, rawStart + offset, out position, 0) && ReadFile(raw, buffer, count, out read, IntPtr.Zero) && read == count;
        }

        static bool IsNtfs(byte[] boot)
        {
            return ReadAt(0, boot, 4096) && Encoding.ASCII.GetString(boot, 3, 4) == "NTFS";
        }

        // Some PCs refuse reads through the volume, so the disk behind it is tried next.
        static bool OpenRaw(SafeFileHandle volume, byte[] boot)
        {
            raw = volume;
            rawStart = 0;
            if (IsNtfs(boot)) return true;
            byte[] number = new byte[12], partition = new byte[256];
            int returned;
            if (!DeviceIoControl(volume, 0x2D1080, null, 0, number, number.Length, out returned, IntPtr.Zero)) return false;
            if (!DeviceIoControl(volume, 0x70048, null, 0, partition, partition.Length, out returned, IntPtr.Zero)) return false;
            raw = CreateFileW("\\\\.\\PhysicalDrive" + BitConverter.ToInt32(number, 4), 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            rawStart = BitConverter.ToInt64(partition, 8);
            return !raw.IsInvalid && IsNtfs(boot);
        }

        // Pairs of first cluster and cluster count. A first cluster of -1 is a hole.
        static List<long[]> Runs(byte[] data, int at, int end)
        {
            List<long[]> runs = new List<long[]>();
            long cluster = 0;
            while (at < end && data[at] != 0)
            {
                int lengthSize = data[at] & 15, offsetSize = data[at] >> 4;
                at++;
                if (at + lengthSize + offsetSize > end || lengthSize > 8 || offsetSize > 8) break;
                long length = 0, offset = 0;
                for (int i = 0; i < lengthSize; i++) length |= (long)data[at + i] << (8 * i);
                for (int i = 0; i < offsetSize; i++) offset |= (long)data[at + lengthSize + i] << (8 * i);
                if (offsetSize > 0 && offsetSize < 8 && (data[at + lengthSize + offsetSize - 1] & 0x80) != 0) offset -= 1L << (8 * offsetSize);
                at += lengthSize + offsetSize;
                cluster += offset;
                runs.Add(new long[] { offsetSize == 0 ? -1 : cluster, length });
            }
            return runs;
        }

        static bool Fix(byte[] data, int at, int size)
        {
            if (data[at] != 'F' || data[at + 1] != 'I' || data[at + 2] != 'L' || data[at + 3] != 'E') return false;
            int list = at + BitConverter.ToUInt16(data, at + 4), count = BitConverter.ToUInt16(data, at + 6);
            for (int i = 1; i < count && list + 2 * i + 1 < at + size && 512 * i <= size; i++)
            {
                int end = at + 512 * i - 2;
                if (data[end] != data[list] || data[end + 1] != data[list + 1]) return false;
                data[end] = data[list + 2 * i];
                data[end + 1] = data[list + 2 * i + 1];
            }
            return true;
        }

        static bool IsFree(SafeFileHandle volume, long cluster, long count)
        {
            byte[] input = BitConverter.GetBytes(cluster), output = new byte[16 + (int)(count / 8) + 64];
            int returned;
            DeviceIoControl(volume, 0x9006F, input, 8, output, output.Length, out returned, IntPtr.Zero);
            if (returned <= 16) return false;
            long first = BitConverter.ToInt64(output, 0);
            for (long i = cluster - first; i < cluster - first + count; i++)
                if (16 + i / 8 >= returned || (output[16 + i / 8] & (1 << (int)(i % 8))) != 0) return false;
            return true;
        }

        // Deleted files still listed by the drive. Content is null once it has been reused or wiped.
        public static List<FileRecord> Deleted(string drive, Regex names, int limit)
        {
            List<FileRecord> found = new List<FileRecord>();
            Dictionary<long, string> known = new Dictionary<long, string>();
            using (SafeFileHandle volume = Open(drive))
            {
                byte[] boot = new byte[4096];
                if (!OpenRaw(volume, boot)) throw new IOException("Windows does not allow this drive to be read directly");
                int cluster = BitConverter.ToUInt16(boot, 11) * (boot[13] > 128 ? 1 << (256 - boot[13]) : boot[13]);
                sbyte recordCode = (sbyte)boot[64];
                int size = recordCode < 0 ? 1 << -recordCode : recordCode * cluster;
                byte[] first = new byte[Math.Max(4096, size)];
                if (!ReadAt(BitConverter.ToInt64(boot, 48) * cluster, first, first.Length) || !Fix(first, 0, size)) throw new IOException("The file table could not be read");
                List<long[]> table = null;
                for (int at = BitConverter.ToUInt16(first, 20); at + 8 < size; at += BitConverter.ToInt32(first, at + 4))
                {
                    int type = BitConverter.ToInt32(first, at);
                    if (type == -1 || BitConverter.ToInt32(first, at + 4) <= 0) break;
                    if (type == 0x80) table = Runs(first, at + BitConverter.ToUInt16(first, at + 32), at + BitConverter.ToInt32(first, at + 4));
                }
                if (table == null) return found;
                byte[] buffer = new byte[4 * 1024 * 1024];
                foreach (long[] run in table)
                {
                    for (long done = 0; run[0] >= 0 && done < run[1] * cluster; done += buffer.Length)
                    {
                        int want = (int)Math.Min(buffer.Length, run[1] * cluster - done);
                        if (!ReadAt(run[0] * cluster + done, buffer, want)) continue;
                        for (int at = 0; at + size <= want && found.Count < limit; at += size)
                        {
                            if (buffer[at] != 'F' || !Fix(buffer, at, size)) continue;
                            FileRecord record = ReadRecord(volume, buffer, at, size, cluster, names, known);
                            if (record != null) found.Add(record);
                        }
                    }
                }
            }
            return found;
        }

        static bool Exists(SafeFileHandle volume, long id)
        {
            byte[] descriptor = new byte[24];
            BitConverter.GetBytes(24).CopyTo(descriptor, 0);
            BitConverter.GetBytes(id).CopyTo(descriptor, 8);
            using (SafeFileHandle file = OpenFileById(volume, descriptor, 0, 7, IntPtr.Zero, 0x02000000)) return !file.IsInvalid || Marshal.GetLastWin32Error() == 5;
        }

        static FileRecord ReadRecord(SafeFileHandle volume, byte[] data, int start, int size, int cluster, Regex names, Dictionary<long, string> known)
        {
            FileRecord record = null;
            byte[] content = null;
            DateTime changed = DateTime.MinValue;
            for (int at = start + BitConverter.ToUInt16(data, start + 20); at + 24 < start + size; )
            {
                int type = BitConverter.ToInt32(data, at), length = BitConverter.ToInt32(data, at + 4);
                if (type == -1 || length <= 0 || at + length > start + size) break;
                int body = at + BitConverter.ToUInt16(data, at + 20);
                if (type == 0x10 && data[at + 8] == 0 && body + 16 < start + size) { long time = BitConverter.ToInt64(data, body + 16); if (time > 0 && time < 2650467743990000000) changed = DateTime.FromFileTime(time); }
                if (type == 0x30 && data[at + 8] == 0 && body + 66 < start + size && data[body + 65] != 2)
                {
                    int chars = data[body + 64];
                    if (body + 66 + 2 * chars > start + size) return null;
                    string name = Encoding.Unicode.GetString(data, body + 66, 2 * chars);
                    if (!names.IsMatch(name)) return null;
                    if ((data[start + 22] & 1) != 0 && Exists(volume, BitConverter.ToUInt32(data, start + 44) | (long)BitConverter.ToUInt16(data, start + 16) << 48)) return null;
                    record = new FileRecord();
                    record.Name = name;
                    record.Folder = FolderPath(volume, BitConverter.ToInt64(data, body), known);
                }
                if (type == 0x80 && data[at + 9] == 0 && record != null)
                {
                    if (data[at + 8] == 0)
                    {
                        int bytes = BitConverter.ToInt32(data, at + 16);
                        if (bytes > 0 && body + bytes <= start + size) { content = new byte[bytes]; Array.Copy(data, body, content, 0, bytes); }
                    }
                    else if (BitConverter.ToInt64(data, at + 16) == 0)
                    {
                        long bytes = BitConverter.ToInt64(data, at + 48);
                        if (bytes > 0 && bytes <= 32 * 1024 * 1024) content = ReadRuns(volume, Runs(data, at + BitConverter.ToUInt16(data, at + 32), at + length), bytes, cluster);
                    }
                }
                at += length;
            }
            if (record == null) return null;
            record.Time = changed;
            record.Content = content;
            return record;
        }

        static byte[] ReadRuns(SafeFileHandle volume, List<long[]> runs, long bytes, int cluster)
        {
            byte[] content = new byte[bytes];
            long done = 0;
            bool any = false;
            foreach (long[] run in runs)
            {
                if (done >= bytes) break;
                long span = run[1] * cluster;
                if (run[0] >= 0)
                {
                    if (span > 64 * 1024 * 1024 || !IsFree(volume, run[0], run[1])) return null;
                    byte[] part = new byte[span];
                    if (!ReadAt(run[0] * cluster, part, part.Length)) return null;
                    Array.Copy(part, 0, content, done, Math.Min(span, bytes - done));
                    if (!any) foreach (byte b in part) if (b != 0) { any = true; break; }
                }
                done += span;
            }
            return any ? content : null;
        }

        // Time of the oldest record, or MinValue when there is no journal.
        public static DateTime JournalStart(string drive)
        {
            using (SafeFileHandle volume = Open(drive))
            {
                byte[] journal = new byte[80], input = new byte[40], output = new byte[65536];
                int returned;
                if (!DeviceIoControl(volume, 0x900F4, null, 0, journal, journal.Length, out returned, IntPtr.Zero)) return DateTime.MinValue;
                Array.Copy(journal, 8, input, 0, 8);
                BitConverter.GetBytes(uint.MaxValue).CopyTo(input, 8);
                Array.Copy(journal, 0, input, 32, 8);
                if (!DeviceIoControl(volume, 0x900BB, input, input.Length, output, output.Length, out returned, IntPtr.Zero) || returned < 50) return DateTime.MinValue;
                return DateTime.FromFileTime(BitConverter.ToInt64(output, 8 + 32));
            }
        }

        // Recent creates, deletes and renames.
        public static List<FileRecord> Changes(string drive, Regex names, uint reasons)
        {
            List<FileRecord> found = new List<FileRecord>();
            Dictionary<long, string> known = new Dictionary<long, string>();
            using (SafeFileHandle volume = Open(drive))
            {
                byte[] journal = new byte[80], input = new byte[40], output = new byte[1 << 20];
                int returned;
                if (!DeviceIoControl(volume, 0x900F4, null, 0, journal, journal.Length, out returned, IntPtr.Zero)) return found;
                Array.Copy(journal, 8, input, 0, 8);
                BitConverter.GetBytes(reasons).CopyTo(input, 8);
                Array.Copy(journal, 0, input, 32, 8);
                while (DeviceIoControl(volume, 0x900BB, input, input.Length, output, output.Length, out returned, IntPtr.Zero) && returned > 8)
                {
                    Parse(output, returned, names, volume, known, found);
                    Array.Copy(output, 0, input, 0, 8);
                }
            }
            return found;
        }
    }
}
'@

function Add-Finding($Level, $Source, $Title, $Detail) {
    $findings.Add([pscustomobject]@{ Level = $Level; Source = $Source; Title = $Title; Detail = @($Detail | Where-Object { $_ }) })
}

function Invoke-Check($Name, $Action) {
    Write-Host ("`rChecking $Name".PadRight(60)) -NoNewline -ForegroundColor DarkGray
    $before = $findings.Count
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $status = & $Action | Select-Object -Last 1
        if ($findings.Count -gt $before) { $status = 'found' }
        elseif (-not $status) { $status = 'clean' }
        $checks.Add([pscustomobject]@{ Name = $Name; Status = $status; Seconds = $watch.Elapsed.TotalSeconds })
    } catch {
        $checks.Add([pscustomobject]@{ Name = $Name; Status = 'failed'; Seconds = $watch.Elapsed.TotalSeconds })
        Add-Finding 'Check by hand' $Name 'Could not be read' @($_.Exception.Message)
    }
}

function Format-Time($Time) {
    if (-not $Time) { return 'unknown time' }
    ([datetime]$Time).ToString('dd MMM yyyy HH:mm', [Globalization.CultureInfo]::InvariantCulture)
}

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-UserFolder {
    if ($MacroAnalyserUsers) { return $MacroAnalyserUsers }
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-*'
    Get-ItemProperty $list -ErrorAction SilentlyContinue |
        ForEach-Object { $_.ProfileImagePath } |
        Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ 'AppData') -ErrorAction SilentlyContinue) }
}

function ConvertFrom-JsonText($Text) {
    $parser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $parser.MaxJsonLength = [int]::MaxValue
    $parser.RecursionLimit = 500
    , $parser.DeserializeObject($Text)
}

function Read-SharedText($Path) {
    $stream = New-Object IO.FileStream($Path, 'Open', 'Read', 'ReadWrite, Delete')
    $reader = New-Object IO.StreamReader($stream, [Text.Encoding]::Default, $true)
    try { $reader.ReadToEnd() } finally { $reader.Dispose() }
}

function New-TempCopy($Path, $Name, $Length = -1) {
    $copy = Join-Path $tempFolder $Name
    [MacroAnalyser.Files]::CopyShared($Path, $copy, $Length)
    $copy
}

function Get-KeyName([int]$Usage) {
    if ($Usage -ge 4 -and $Usage -le 29) { return [string][char](61 + $Usage) }
    if ($Usage -ge 30 -and $Usage -le 38) { return [string]($Usage - 29) }
    if ($Usage -ge 58 -and $Usage -le 69) { return 'F' + ($Usage - 57) }
    $names = @{ 39 = '0'; 40 = 'Enter'; 41 = 'Esc'; 42 = 'Backspace'; 43 = 'Tab'; 44 = 'Space'; 45 = '-'; 46 = '='
        57 = 'Caps Lock'; 73 = 'Insert'; 76 = 'Delete'; 79 = 'Right'; 80 = 'Left'; 81 = 'Down'; 82 = 'Up'
        224 = 'Left Ctrl'; 225 = 'Left Shift'; 226 = 'Left Alt'; 227 = 'Left Win'; 228 = 'Right Ctrl'; 229 = 'Right Shift'; 230 = 'Right Alt' }
    if ($names.ContainsKey($Usage)) { return $names[$Usage] }
    "key $Usage"
}

function Get-MouseButtonName([int]$Number) {
    $names = @{ 1 = 'left click'; 2 = 'right click'; 3 = 'middle click'; 4 = 'back'; 5 = 'forward' }
    if ($names.ContainsKey($Number)) { $names[$Number] } else { "mouse button $Number" }
}

function Format-Steps($Steps) {
    $shown = @($Steps | Select-Object -First 40)
    $text = $shown -join ', '
    if (@($Steps).Count -gt $shown.Count) { $text += ', and {0} more steps' -f (@($Steps).Count - $shown.Count) }
    $text
}

# Logitech G HUB

# A release is stored without isDown.
function Get-GHubSteps($Part) {
    if ($Part -isnot [Collections.IDictionary] -or -not $Part.ContainsKey('components')) { return }
    foreach ($component in @($Part['components'])) {
        foreach ($kind in @($component.Keys)) {
            $value = $component[$kind]
            if ($value -isnot [Collections.IDictionary]) { continue }
            switch ($kind) {
                'delay' { '{0} ms' -f [int]$value['durationMs'] }
                'keyboard' {
                    $name = if ($value['displayName']) { $value['displayName'] } else { Get-KeyName $value['hidUsage'] }
                    $name + $(if ($value['isDown']) { ' down' } else { ' up' })
                }
                'mouse' {
                    if ($value['button']) { (Get-MouseButtonName $value['button']['hidUsage']) + $(if ($value['button']['isDown']) { ' down' } else { ' up' }) }
                    if ($value['wheel']) { if ($value['wheel']['isPositive']) { 'scroll up' } else { 'scroll down' } }
                }
                'textBlock' { 'types ' + $value['text'] }
                'mouseMacro' { if ($value['action'] -eq 'BUTTON_DOUBLE_CLICK') { 'double click down' } else { "mouse $($value['action'])" } }
                'keystroke' { (Get-KeyName $value['code']) + ' down' }
                default { $kind + $(if ($value['action'] -is [string]) { ' ' + $value['action'] }) }
            }
        }
    }
}

function Get-GHubMacro($Settings) {
    $apps = @{}
    foreach ($app in @($Settings['applications']['applications'])) { $apps[$app['applicationId']] = $app['name'] }

    $buttons = @{}
    foreach ($entry in @($Settings['profiles']['profiles'])) {
        foreach ($assignment in @($entry['assignments'])) {
            $id = [string]$assignment['cardId']
            $slot = [string]$assignment['slotId']
            $button = $slot
            if ($slot -match '_([a-z]+\d+)_m(\d+)(_shifted)?$') {
                $button = $matches[1].ToUpper()
                if ($matches[2] -ne '1') { $button += ' in mode ' + $matches[2] }
                if ($matches[3]) { $button += ' with G-Shift' }
            }
            $profileName = ([string]$entry['name']) -replace '^PROFILE_NAME_DEFAULT$', 'Default'
            $game = ([string]$apps[$entry['applicationId']]) -replace '^APPLICATION_NAME_DESKTOP$', 'Desktop'
            if (-not $buttons.ContainsKey($id)) { $buttons[$id] = @() }
            $buttons[$id] += "$button, profile $profileName, $(if ($game) { $game } else { 'unknown game' })"
        }
    }

    foreach ($id in @($buttons.Keys | Where-Object { $_.StartsWith('0f82f693-5b78-4cf5-867e-0407') })) {
        [pscustomobject]@{ Id = $id; Name = 'Double click'; Lines = @('One press sends two clicks'); Buttons = $buttons[$id] }
    }
    foreach ($card in @($Settings['cards']['cards'])) {
        $macro = $card['macro']
        if ($card['readOnly'] -or $macro -isnot [Collections.IDictionary]) { continue }
        $id = [string]$card['id']
        $on = @($buttons[$id] | Where-Object { $_ })
        if ($macro['type'] -eq 'MOUSE' -and $macro['mouse']['action'] -eq 'BUTTON_DOUBLE_CLICK') {
            if ($on) { [pscustomobject]@{ Id = $id; Name = 'Double click'; Lines = @('One press sends two clicks'); Buttons = $on } }
            continue
        }
        $sequence = $macro['sequence']
        if ($sequence -isnot [Collections.IDictionary]) { continue }
        $lines = @()
        $count = 0
        foreach ($part in @(@('simpleSequence', ''), @('pressSequence', 'On press: '), @('heldSequence', 'Repeats while held: '), @('toggleSequence', 'Repeats until pressed again: '), @('releaseSequence', 'On release: '))) {
            $steps = @(Get-GHubSteps $sequence[$part[0]])
            if (-not $steps) { continue }
            $count += @($steps | Where-Object { $_ -notmatch '^\d+ ms$' -and $_ -notmatch ' up$' -or $_ -eq 'scroll up' }).Count
            if ($part[1].StartsWith('Repeats')) { $count++ }
            $lines += $part[1] + (Format-Steps $steps)
        }
        if ($count -lt 2) { continue }
        if ($sequence['useDefaultDelay']) { $lines += '{0} ms between steps' -f [int]$sequence['defaultDelay'] }
        [pscustomobject]@{ Id = $id; Name = [string]$card['name']; Lines = $lines; Buttons = $on }
    }
}

# Macros still in the memory of G HUB, including ones deleted since it was opened.
function Get-GHubMemoryMacro {
    foreach ($process in @(Get-Process lghub_agent, lghub -ErrorAction SilentlyContinue)) {
        foreach ($hit in [MacroAnalyser.Memory]::Values($process.Id, @('"sequence"'), 4000)) {
            if ($hit[0] -notmatch '"macro":\s*\{') { continue }
            $ids = [regex]::Matches($hit[0], '"id":\s*"([0-9a-f]{8}-[0-9a-f-]{27})"')
            $names = [regex]::Matches($hit[0], '"name":\s*"([^"]{1,120})",\s*"attribute"')
            $name = if ($hit[2] -match '^\s*,\s*"type":\s*"SEQUENCE"\s*\},\s*"name":\s*"([^"]{1,120})"') { $matches[1] } elseif ($names.Count) { $names[$names.Count - 1].Groups[1].Value }
            if (-not $name) { continue }
            try { $sequence = ConvertFrom-JsonText $hit[1] } catch { continue }
            $card = @{ id = $(if ($ids.Count) { $ids[$ids.Count - 1].Groups[1].Value } else { $name }); name = [MacroAnalyser.Files]::FromLatin1($name); macro = @{ type = 'SEQUENCE'; sequence = $sequence }; readOnly = $hit[0] -match '"readOnly":\s*true' }
            Get-GHubMacro @{ applications = @{ applications = @() }; profiles = @{ profiles = @() }; cards = @{ cards = @($card) } }
        }
    }
}

function Get-LuaScript($Value, $Depth = 0) {
    if ($Depth -gt 30) { return }
    if ($Value -is [string]) { if ($Value -match 'function\s+OnEvent') { $Value } return }
    if ($Value -is [Collections.IDictionary]) { foreach ($key in @($Value.Keys)) { Get-LuaScript $Value[$key] ($Depth + 1) } }
    elseif ($Value -is [object[]]) { foreach ($item in $Value) { Get-LuaScript $item ($Depth + 1) } }
}

function Add-LuaFinding($Text, $Where, $Saved) {
    $code = $Text -replace '(?s)--\[\[.*?\]\]', '' -replace '--[^\r\n]*', ''
    $calls = 'PressMouseButton|PressAndReleaseMouseButton|PressKey|PressAndReleaseKey|PlayMacro|MoveMouseRelative|MoveMouseTo|MoveMouseWheel'
    if ($code -notmatch $calls) { return }
    $lines = @($code -split '\r?\n' | Where-Object { $_ -match "$calls|Sleep|IsMouseButtonPressed|arg\s*==" } | ForEach-Object { $_.Trim() })
    Add-Finding 'Macro on a button' 'Logitech G HUB' 'Lua script that clicks or presses keys' (@($Where) + "Saved $(Format-Time $Saved)" + @($lines | Select-Object -First 20))
}

function Get-GHubVersion($Database, $Log) {
    $wal = if ($Log) { $Log } else { "$Database-wal" }
    $copy = New-TempCopy $Database 'ghub.db'
    $walCopy = if (Test-Path -LiteralPath $wal) { New-TempCopy $wal 'ghub.full' }
    $cuts = @(0)
    if ($walCopy) { $cuts += @([MacroAnalyser.Sqlite]::CommitEnds($walCopy) | Select-Object -Last 60) }

    if ($walCopy) {
        foreach ($file in [MacroAnalyser.WriteLog]::OldVersions($walCopy, $copy, (Join-Path $tempFolder 'ghubold'))) {
            try {
                foreach ($row in [MacroAnalyser.Sqlite]::Query($file, 'select _date_created as saved, file from data order by _id desc limit 1')) {
                    if ($row['file'].TrimEnd().EndsWith('}')) { [pscustomobject]@{ Saved = ConvertFrom-UtcText $row['saved']; Text = $row['file'] } }
                }
            } catch { }
            Remove-Item "$file*" -Force -ErrorAction SilentlyContinue
        }
    }
    $number = 0
    foreach ($cut in $cuts) {
        $number++
        $file = Join-Path $tempFolder "ghub$number.db"
        [IO.File]::Copy($copy, $file, $true)
        if ($cut -gt 0) { [MacroAnalyser.Files]::CopyShared($walCopy, "$file-wal", $cut) }
        try {
            foreach ($row in [MacroAnalyser.Sqlite]::Query($file, 'select _date_created as saved, file from data order by _id desc limit 1')) {
                [pscustomobject]@{ Saved = ConvertFrom-UtcText $row['saved']; Text = $row['file'] }
            }
            if ($number -eq 1) {
                foreach ($row in [MacroAnalyser.Sqlite]::Query($file, 'select _date_created as saved, file from snapshots order by _id')) {
                    [pscustomobject]@{ Saved = ConvertFrom-UtcText $row['saved']; Text = $row['file'] }
                }
            }
        } catch {
            if ($cut -eq $cuts[-1]) { throw }
        } finally {
            Remove-Item "$file*" -Force -ErrorAction SilentlyContinue
        }
    }
}

function ConvertFrom-UtcText($Text) {
    $time = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]'AssumeUniversal'
    if ([datetime]::TryParse($Text, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$time)) { $time }
}

function Test-GHub {
    $installed = $false
    foreach ($user in Get-UserFolder) {
        $folder = Join-Path $user 'AppData\Local\LGHUB'
        $database = Join-Path $folder 'settings.db'
        if (-not (Test-Path -LiteralPath $database)) {
            $old = Join-Path $folder 'settings.json'
            if (-not (Test-Path -LiteralPath $old)) { continue }
            $installed = $true
            $versions = @([pscustomobject]@{ Saved = (Get-Item -LiteralPath $old).LastWriteTime; Text = Read-SharedText $old })
        } else {
            $installed = $true
            $versions = @(Get-GHubVersion $database)
        }
        foreach ($version in $versions) {
            $macros = @()
            $scripts = @()
            if ($version.Text -match '"sequence"|BUTTON_DOUBLE_CLICK|867e-0407|OnEvent') {
                try { $settings = ConvertFrom-JsonText $version.Text } catch { $version.Text = ''; $settings = @{ applications = @{ applications = @() }; profiles = @{ profiles = @() }; cards = @{ cards = @() } } }
                $macros = @(Get-GHubMacro $settings)
                if ($version.Text.Contains('OnEvent')) { $scripts = @(Get-LuaScript $settings) }
            }
            $version | Add-Member Macros $macros
            $version | Add-Member Scripts $scripts
        }

        $now = $versions[-1]
        $current = $now.Macros
        $running = if (Get-Process lghub_agent -ErrorAction SilentlyContinue) { 'G HUB is running' } else { 'G HUB is closed' }

        $history = @{}
        foreach ($version in $versions) {
            foreach ($macro in $version.Macros) {
                if (-not $history.ContainsKey($macro.Id)) { $history[$macro.Id] = @{} }
                foreach ($button in $macro.Buttons) { $history[$macro.Id][$button] = "Was on $button until after $(Format-Time $version.Saved)" }
            }
        }
        foreach ($macro in $current) {
            $wasOn = @($history[$macro.Id].Keys | Where-Object { $macro.Buttons -notcontains $_ } | ForEach-Object { $history[$macro.Id][$_] })
            $detail = @($macro.Buttons | ForEach-Object { "Button $_" }) + $wasOn + $macro.Lines + @("Settings saved $(Format-Time $now.Saved)", $running)
            $level = if ($macro.Buttons) { 'Macro on a button' } else { 'Macro saved, not on a button' }
            Add-Finding $level 'Logitech G HUB' $macro.Name $detail
        }

        $seen = @{}
        foreach ($macro in $current) { $seen[$macro.Id] = $true }
        for ($i = $versions.Count - 2; $i -ge 0; $i--) {
            foreach ($macro in $versions[$i].Macros) {
                if ($seen.ContainsKey($macro.Id)) { continue }
                $seen[$macro.Id] = $true
                $detail = @($history[$macro.Id].Values) + $macro.Lines + @("Last seen $(Format-Time $versions[$i].Saved)")
                Add-Finding 'Deleted macro recovered' 'Logitech G HUB' $macro.Name $detail
            }
        }

        if ($running -eq 'G HUB is running' -and -not $MacroAnalyserUsers) {
            foreach ($macro in @(Get-GHubMemoryMacro)) {
                if ($seen.ContainsKey($macro.Id)) { continue }
                $seen[$macro.Id] = $true
                Add-Finding 'Deleted macro recovered' 'Logitech G HUB' $macro.Name ($macro.Lines + 'Found in the memory of G HUB, so it was deleted after G HUB was last opened')
            }
        }
        $namePattern = '"type":\s*"SEQUENCE"\s*\},\s*"name":\s*"([^"]{1,120})"'
        $names = @{}
        foreach ($version in $versions) { foreach ($match in [regex]::Matches($version.Text, $namePattern)) { $names[$match.Groups[1].Value] = $true } }
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Filter 'settings.db*' -Force -File)) {
            $text = [MacroAnalyser.Files]::ReadLatin1($file.FullName)
            foreach ($match in [regex]::Matches($text, $namePattern)) {
                $name = [MacroAnalyser.Files]::FromLatin1($match.Groups[1].Value)
                if ($names.ContainsKey($name)) { continue }
                $names[$name] = $true
                Add-Finding 'Deleted macro recovered' 'Logitech G HUB' $name @('Only the name is left, so the steps and time are gone', "Found in $($file.Name)")
            }
        }

        $luaSeen = @{}
        for ($i = $versions.Count - 1; $i -ge 0; $i--) {
            foreach ($script in $versions[$i].Scripts) {
                if ($luaSeen.ContainsKey($script)) { continue }
                $luaSeen[$script] = $true
                $where = if ($i -eq $versions.Count - 1) { 'In the current settings' } else { 'Deleted from the settings' }
                Add-LuaFinding $script $where $versions[$i].Saved
            }
        }
        $scriptPattern = '"scriptId":\s*"([^"]+)"'
        $gone = @{}
        foreach ($version in $versions) { foreach ($match in [regex]::Matches($version.Text, $scriptPattern)) { $gone[$match.Groups[1].Value] = $version.Saved } }
        foreach ($match in [regex]::Matches($now.Text, $scriptPattern)) { $gone.Remove($match.Groups[1].Value) }
        foreach ($id in @($gone.Keys)) {
            Add-Finding 'Deleted macro recovered' 'Logitech G HUB' 'Lua script was switched on and then removed' @("Last seen $(Format-Time $gone[$id])", 'The script itself is gone')
        }
        $scripts = Join-Path $folder 'scripts'
        $scriptIds = @([regex]::Matches($now.Text, $scriptPattern) | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
        $scriptFiles = @(Get-ChildItem -LiteralPath $scripts -Recurse -File -Force -Filter *.lua -ErrorAction SilentlyContinue)
        if ($scriptIds.Count -gt $scriptFiles.Count) {
            Add-Finding 'Deleted macro recovered' 'Logitech G HUB' 'A profile still points to a Lua script that was deleted' @("Settings saved $(Format-Time $now.Saved)", 'The script itself is gone')
        }
        if (Test-Path -LiteralPath $scripts) {
            $switchedOn = if ($now.Text -match '"scriptId":\s*"[^"]+"') { 'At least one profile has its script switched on' } else { 'No profile has a script switched on' }
            foreach ($file in $scriptFiles) {
                $config = Join-Path $file.DirectoryName 'config.json'
                $name = if ((Test-Path -LiteralPath $config) -and (Read-SharedText $config) -match '"name"\s*:\s*"([^"]+)"') { "Script $($matches[1]), " } else { '' }
                Add-LuaFinding (Read-SharedText $file.FullName) @("$name$($file.FullName)", $switchedOn) $file.LastWriteTime
            }
        }

        $item = Get-Item -LiteralPath $(if (Test-Path -LiteralPath $database) { $database } else { $old }) -Force
        if ($item.IsReadOnly) { Add-Finding 'Check by hand' 'Logitech G HUB' 'Settings file is set to read only' @('This stops G HUB saving changes', $item.FullName) }
        $agent = Get-Process lghub_agent -ErrorAction SilentlyContinue | Select-Object -First 1
        $started = try { $agent.StartTime } catch { }
        if (-not $current -and $now.Saved -gt (Get-Date).AddMinutes(-30) -and (-not $started -or $now.Saved -gt $started.AddMinutes(3))) {
            Add-Finding 'Check by hand' 'Logitech G HUB' 'Settings were saved in the last 30 minutes' @("Saved $(Format-Time $now.Saved)", 'Ask what was changed')
        }
        $created = if ($now.Text -match '"created":\s*"([^"]+)"') { ConvertFrom-UtcText $matches[1] }
        if ($created -and $created -gt (Get-Date).AddDays(-3)) {
            Add-Finding 'Check by hand' 'Logitech G HUB' 'Settings were reset or G HUB was reinstalled' @("New settings made $(Format-Time $created)")
        }
    }
    if (-not $installed) { 'missing' }
}

# Logitech Gaming Software, the program before G HUB

function Test-LogitechGamingSoftware {
    $installed = $false
    foreach ($user in Get-UserFolder) {
        $folder = Join-Path $user 'AppData\Local\Logitech\Logitech Gaming Software\profiles'
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        $installed = $true
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Filter *.xml -File)) {
            $xml = New-Object Xml.XmlDocument
            $xml.XmlResolver = $null
            $xml.LoadXml((Read-SharedText $file.FullName))
            $buttons = @{}
            foreach ($node in $xml.SelectNodes("//*[local-name()='assignment']")) {
                $buttons[$node.GetAttribute('macroguid')] += @($node.GetAttribute('contextid'))
            }
            foreach ($node in $xml.SelectNodes("//*[local-name()='macro']")) {
                $steps = @()
                foreach ($step in $node.SelectNodes(".//*[local-name()='key' or local-name()='delay' or local-name()='mousebutton']")) {
                    if ($step.LocalName -eq 'delay') { $steps += $step.GetAttribute('milliseconds') + ' ms' }
                    else { $steps += ($step.GetAttribute('value') + ' ' + $step.GetAttribute('direction')).Trim() }
                }
                if (@($steps | Where-Object { $_ -match ' down$' }).Count -lt 2) { continue }
                $on = @($buttons[$node.GetAttribute('guid')] | Where-Object { $_ })
                $level = if ($on) { 'Macro on a button' } else { 'Macro saved, not on a button' }
                $detail = @($on | ForEach-Object { "Button $_" }) + @((Format-Steps $steps), "Saved $(Format-Time $file.LastWriteTime)")
                Add-Finding $level 'Logitech Gaming Software' $node.GetAttribute('name') $detail
            }
            if ($xml.InnerText -match 'function\s+OnEvent') { Add-LuaFinding $xml.InnerText $file.FullName $file.LastWriteTime }
        }
    }
    if (-not $installed) { 'missing' }
}

# Memory inside Logitech mice, read with HID++ 2.0 feature 0x8100

function Read-LogitechSector($Device, $Index, $Feature, $Sector, $Size) {
    $data = New-Object byte[] $Size
    for ($offset = 0; $offset -lt $Size; $offset += 16) {
        $at = [Math]::Min($offset, $Size - 16)
        $reply = $null
        for ($try = 0; $try -lt 3 -and -not $reply; $try++) {
            $reply = $Device.Ask($Index, $Feature, 5, [byte[]](($Sector -shr 8), ($Sector -band 255), ($at -shr 8), ($at -band 255)), 600)
        }
        if (-not $reply) { return }
        [Array]::Copy($reply, 0, $data, $at, 16)
    }
    , $data
}

function Get-LogitechSteps($Read, $Sector, $Address, $SectorSize) {
    $steps = @()
    $repeat = $null
    $data = & $Read $Sector
    $count = 0
    while ($data -and $count -lt 500) {
        $count++
        if ($Address -ge $SectorSize - 2) { break }
        $code = $data[$Address]
        $argument = if ($Address + 2 -lt $SectorSize) { ([int]$data[$Address + 1] -shl 8) + $data[$Address + 2] } else { 0 }
        if ($code -eq 0xFF) { break }
        if ($code -eq 0x60) {
            $Sector = $argument
            $Address = ([int]$data[$Address + 3] -shl 8) + $data[$Address + 4]
            $data = & $Read $Sector
            continue
        }
        switch ($code) {
            0x02 { $repeat = 'Repeats while held' }
            0x03 { $repeat = 'Repeats until pressed again' }
            0x40 { $steps += "$argument ms" }
            { $_ -in 0x41, 0x42 } {
                for ($bit = 0; $bit -lt 16; $bit++) {
                    if ($argument -band (1 -shl $bit)) { $steps += (Get-MouseButtonName ($bit + 1)) + $(if ($code -eq 0x41) { ' down' } else { ' up' }) }
                }
            }
            { $_ -in 0x43, 0x44 } {
                $usages = @(0..7 | Where-Object { ($argument -shr 8) -band (1 -shl $_) } | ForEach-Object { 224 + $_ })
                if ($argument -band 255) { $usages += $argument -band 255 }
                foreach ($usage in $usages) { $steps += (Get-KeyName $usage) + $(if ($code -eq 0x43) { ' down' } else { ' up' }) }
            }
        }
        $Address += $(if ($code -lt 0x20) { 1 } elseif ($code -lt 0x40) { 2 } elseif ($code -lt 0x60) { 3 } else { 5 })
    }
    [pscustomobject]@{ Steps = $steps; Repeat = $repeat }
}

function Get-LogitechName($Device, $Index) {
    $reply = $Device.Ask($Index, 0, 0, [byte[]](0x00, 0x05), 500)
    if (-not $reply -or $reply[0] -eq 0) { return }
    $feature = $reply[0]
    $length = $Device.Ask($Index, $feature, 0, [byte[]]@(), 500)
    if (-not $length) { return }
    $name = ''
    while ($name.Length -lt $length[0]) {
        $part = $Device.Ask($Index, $feature, 1, [byte[]](, [byte]$name.Length), 500)
        if (-not $part) { break }
        $name += [Text.Encoding]::ASCII.GetString($part)
    }
    $name.Split([char]0)[0].Trim()
}

function Test-LogitechCrc($Data) {
    $crc = 0xFFFF
    for ($i = 0; $i -lt $Data.Length - 2; $i++) {
        $value = (($crc -shr 8) -bxor $Data[$i]) -band 255
        $value = $value -bxor ($value -shr 4)
        $crc = (($crc -shl 8) -bxor ($value -shl 12) -bxor ($value -shl 5) -bxor $value) -band 0xFFFF
    }
    $crc -eq (([int]$Data[$Data.Length - 2] -shl 8) + $Data[$Data.Length - 1])
}

function Test-LogitechMemory {
    $all = @([MacroAnalyser.HidDevice]::List() | Where-Object { $_.Vendor -eq 0x046D -and $_.UsagePage -ge 0xFF00 })
    $long = @($all | Where-Object { $_.InputLength -eq 20 -and $_.OutputLength -eq 20 })
    if (-not $all) { return 'missing' }
    $readAny = $false

    foreach ($info in $long) {
        $device = New-Object MacroAnalyser.HidDevice($info, $true)
        try {
            foreach ($index in 255, 1, 2) {
                $reply = $device.Ask($index, 0, 0, [byte[]](0x81, 0x00), 500)
                if (-not $reply -and $index -eq 1 -and -not $readAny) {
                    Write-Host ("`rMove the Logitech mouse so it wakes up".PadRight(60)) -ForegroundColor Yellow
                    for ($try = 0; $try -lt 16 -and -not $reply; $try++) { $reply = $device.Ask($index, 0, 0, [byte[]](0x81, 0x00), 500) }
                }
                if (-not $reply -or $reply[0] -eq 0) { continue }
                $feature = $reply[0]
                $description = $device.Ask($index, $feature, 0, [byte[]]@(), 600)
                if (-not $description) { continue }
                $size = ([int]$description[7] -shl 8) + $description[8]
                if ($size -lt 64 -or $size -gt 1024) { continue }
                $buttonCount = [Math]::Min([int]$description[5], 16)

                $cache = @{}
                $read = {
                    param($number)
                    if (-not $cache.ContainsKey($number)) { $cache[$number] = Read-LogitechSector $device $index $feature $number $size }
                    , $cache[$number]
                }

                $directory = Read-LogitechSector $device $index $feature 0 $size
                if (-not $directory) { continue }
                $name = Get-LogitechName $device $index
                if (-not $name) { $name = $info.Name }
                $readAny = $true
                $mode = $device.Ask($index, $feature, 2, [byte[]]@(), 600)
                $modeText = if ($mode -and $mode[0] -eq 1) { 'The mouse is using its own memory now' } else { 'The mouse is controlled by G HUB now' }

                $used = @{}
                for ($entry = 0; $entry + 4 -le $size; $entry += 4) {
                    $sector = ([int]$directory[$entry] -shl 8) + $directory[$entry + 1]
                    if ($sector -eq 0xFFFF -or $sector -eq 0) { break }
                    $page = & $read $sector
                    if (-not $page -or -not (Test-LogitechCrc $page)) { continue }
                    $enabled = $directory[$entry + 2] -eq 1
                    $used[$sector] = $true
                    foreach ($bank in @(@{ Start = 32; Text = '' }, @{ Start = 96; Text = ' with G-Shift' })) {
                        for ($button = 0; $button -lt $buttonCount; $button++) {
                            $at = $bank.Start + 4 * $button
                            if (($page[$at] -shr 4) -ne 0) { continue }
                            $macroSector = (($page[$at] -band 15) -shl 8) + $page[$at + 1]
                            $macroAddress = ([int]$page[$at + 2] -shl 8) + $page[$at + 3]
                            if ($macroSector -eq 0) { continue }
                            $used[$macroSector] = $true
                            $macro = Get-LogitechSteps $read $macroSector $macroAddress $size
                            $profileNumber = 1 + $entry / 4
                            $detail = @("Button $($button + 1)$($bank.Text), memory profile $profileNumber$(if (-not $enabled) { ' (switched off)' })", $macro.Repeat, (Format-Steps $macro.Steps), $modeText)
                            Add-Finding $(if ($enabled) { 'Macro on a button' } else { 'Macro saved, not on a button' }) 'Logitech mouse memory' $name $detail
                        }
                    }
                }
                # Macros no button uses any more stay here until something is saved over them.
                for ($sector = 1; $sector -lt [Math]::Min([int]$description[6], 32); $sector++) {
                    if ($used.ContainsKey($sector)) { continue }
                    $page = & $read $sector
                    if (-not $page -or $page[0] -eq 0xFF -or -not (Test-LogitechCrc $page)) { continue }
                    $macro = Get-LogitechSteps $read $sector 0 $size
                    if (@($macro.Steps | Where-Object { $_ -match ' down$' }).Count -lt 2) { continue }
                    Add-Finding 'Deleted macro recovered' 'Logitech mouse memory' $name @('Left over in the mouse, no button uses it now', $macro.Repeat, (Format-Steps $macro.Steps))
                }
            }
        } finally { $device.Dispose() }
    }
    if (-not $readAny) { 'unreadable' }
}

# AutoHotkey and other macro programs

$macroPrograms = @(
    @{ Name = 'AutoHotkey'; Match = 'autohotkey|ahk2exe|^ahk\b' }
    @{ Name = 'AutoIt'; Match = 'autoit(3|\b)' }
    @{ Name = 'TinyTask'; Match = 'tiny ?task' }
    @{ Name = 'Auto clicker'; Match = 'auto[ _-]?click|fast ?click(er)?\b|clickermann|free mouse clicker|auto mouse click|murgee' }
    @{ Name = "Pulover's Macro Creator"; Match = 'macro ?creator' }
    @{ Name = 'Macro recorder'; Match = 'macro ?recorder|mouse ?recorder|jitbit|mini ?mouse ?macro|ghost ?mouse|\bremouse\b|macro ?toolworks|macro ?gamer|tg ?macro|keymouse ?go|quick macros|do ?it ?again' }
    @{ Name = 'Keyran'; Match = 'keyran' }
    @{ Name = 'BotMek'; Match = 'botmek' }
    @{ Name = 'UoPilot'; Match = 'uo ?pilot' }
    @{ Name = 'X-Mouse Button Control'; Match = 'x-?mouse ?button|xmousebuttoncontrol' }
    @{ Name = 'reWASD'; Match = '\brewasd' }
    @{ Name = 'JoyToKey'; Match = 'joy ?to ?key' }
    @{ Name = 'AntiMicroX'; Match = 'antimicro' }
    @{ Name = 'kanata or KMonad'; Match = '^kanata|^kmonad' }
)

$scriptExtensions = '.ahk', '.ahk1', '.ahk2', '.ah1', '.ah2', '.au3', '.a3x', '.pmc', '.mmmacro', '.amc2', '.mrf'
$scriptNames = '(' + (($scriptExtensions | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')$'
$skipFolders = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($name in 'node_modules', '.git', '$Recycle.Bin', 'WinSxS', 'System Volume Information', 'Packages', 'assets', 'Cache', 'Code Cache', 'GPUCache', 'WindowsApps', '.gradle', '.m2', 'site-packages', 'steamapps') { [void]$skipFolders.Add($name) }
[void]$skipFolders.Add($env:SystemRoot)

function Get-MacroProgramName($Texts) {
    foreach ($text in @($Texts | Where-Object { $_ })) {
        foreach ($program in $macroPrograms) { if ($text -match $program.Match) { return $program.Name } }
    }
}

function Get-ExeTexts($Path) {
    $name = [IO.Path]::GetFileNameWithoutExtension($Path)
    try {
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        @($name, $version.ProductName, $version.FileDescription, $version.OriginalFilename, $version.InternalName)
    } catch { , @($name) }
}

function Get-SignerName($Path) {
    try { (Get-AuthenticodeSignature -LiteralPath $Path).SignerCertificate.Subject } catch { }
}

# What an AutoHotkey or AutoIt script does, or nothing if it sends no input.
function Get-ScriptActivity($Text) {
    $code = ($Text -replace '(?sm)^\s*/\*.*?\*/', '') -split '\r?\n' | ForEach-Object { ($_ -replace '(^|\s);.*$', '').Trim() } | Where-Object { $_ }
    $sends = '(?i)\b(Send(Input|Event|Play|Raw|Text)?|Click|MouseClick(Drag)?|MouseDown|MouseUp|ControlSend|ControlClick|keybd_event|mouse_event)\b(?!\s*:?=)'
    $lines = @($code | Where-Object { $_ -match $sends -and $_ -notmatch '^#|^(SendMode|SetKeyDelay|SetMouseDelay)\b' })
    if (-not $lines) { return }
    $hotkeys = @($code | Where-Object { $_ -match '^[^"'']{1,40}::' -and $_ -notmatch '^:' })
    $loops = @($code | Where-Object { $_ -match '(?i)^\s*(Loop\b|While\b|SetTimer\b|For\b)|Sleep' })
    $target = ($code -join "`n") -match '(?i)minecraft|javaw|GLFW30|lunar client|badlion|feather'
    $shown = @($code | Where-Object { $_ -match $sends -or $_ -match '::|(?i)^\s*(Loop\b|While\b|SetTimer\b)|Sleep|WinActive|IfWinActive|GetKeyState' } | Select-Object -First 20)
    [pscustomobject]@{ Lines = $shown; Hotkeys = $hotkeys.Count; Loops = $loops.Count; Minecraft = $target }
}

function Test-RunningMacroPrograms {
    $handled = @{}
    foreach ($window in [MacroAnalyser.Desktop]::Windows()) {
        if ($window.Class -notin 'AutoHotkey', 'AutoIt v3' -or $handled.ContainsKey($window.ProcessId)) { continue }
        $handled[$window.ProcessId] = $true
        $exe = [MacroAnalyser.Desktop]::ProcessPath($window.ProcessId)
        $started = try { (Get-Process -Id $window.ProcessId).StartTime } catch { }
        $kind = if ($window.Class -eq 'AutoHotkey') { 'AutoHotkey' } else { 'AutoIt' }
        $scriptPath = $window.Title -replace ' - AutoHotkey v?[\d.].*$', ''
        $text = $null
        if ($scriptPath -and $scriptPath -ne $exe -and (Test-Path -LiteralPath $scriptPath -PathType Leaf -ErrorAction SilentlyContinue)) { $text = Read-SharedText $scriptPath }
        elseif ($exe) { $text = [MacroAnalyser.Files]::AutoHotkeyScript($exe); $scriptPath = $exe }
        $activity = if ($text) { Get-ScriptActivity $text }
        $detail = @("Script $scriptPath", "Program $exe", "Started $(Format-Time $started)")
        if ($activity) {
            if ($activity.Minecraft) { $detail += 'Mentions Minecraft' }
            Add-Finding 'Macro running now' $kind ([IO.Path]::GetFileName($scriptPath)) ($detail + $activity.Lines)
        } elseif ($text) {
            Add-Finding 'Macro program on this PC' $kind ([IO.Path]::GetFileName($scriptPath)) ($detail + 'Running, but the script has no clicks or key presses')
        } else {
            Add-Finding 'Macro running now' $kind ([IO.Path]::GetFileName($scriptPath)) ($detail + 'The script could not be read')
        }
    }

    $commands = @{}
    foreach ($process in @(Get-CimInstance Win32_Process -Property ProcessId, Name, CommandLine -ErrorAction SilentlyContinue)) { $commands[[int]$process.ProcessId] = $process.CommandLine }
    foreach ($process in @(Get-Process)) {
        if ($handled.ContainsKey($process.Id)) { continue }
        $exe = [MacroAnalyser.Desktop]::ProcessPath($process.Id)
        if (-not $exe -or $exe.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $name = Get-MacroProgramName (Get-ExeTexts $exe)
        if ($name) {
            $started = try { $process.StartTime } catch { }
            Add-Finding 'Macro running now' $name ([IO.Path]::GetFileName($exe)) @("Program $exe", "Started $(Format-Time $started)")
            continue
        }
        if ($process.ProcessName -match '^(python|pythonw|py|node|bun|deno)$') {
            foreach ($match in [regex]::Matches([string]$commands[$process.Id], '"([^"]+\.(?:pyw?|m?js))"|(\S+\.(?:pyw?|m?js))')) {
                $path = $match.Groups[1].Value + $match.Groups[2].Value
                if (-not (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)) { continue }
                $text = Read-SharedText $path
                if ($text -notmatch '(?m)^\s*(import|from)\s+(pynput|pyautogui|pydirectinput|mouse|keyboard|autoit|win32api)\b|require\(.(robotjs|@nut-tree|uiohook)|SendInput|mouse_event') { continue }
                $lines = @($text -split '\r?\n' | Where-Object { $_ -match 'click|press|release|SendInput|mouse_event|sleep' } | Select-Object -First 15 | ForEach-Object { $_.Trim() })
                Add-Finding 'Macro running now' 'Script' ([IO.Path]::GetFileName($path)) (@("Script $path") + $lines)
            }
        }
    }
}

function Get-ScriptFile {
    $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 2 or DriveType = 3' -ErrorAction SilentlyContinue)
    $pattern = New-Object Text.RegularExpressions.Regex($scriptNames, 'IgnoreCase')
    $paths = @()
    $slow = @($drives)
    if (Test-Admin) {
        $slow = @()
        foreach ($drive in $drives) {
            if ($drive.FileSystem -ne 'NTFS') { $slow += $drive; continue }
            try { $paths += [MacroAnalyser.Volume]::AllFiles($drive.DeviceID, $pattern) | Where-Object { $_.Folder } | ForEach-Object { Join-Path $_.Folder $_.Name } }
            catch { $slow += $drive }
        }
    }
    $appData = @(Get-UserFolder | ForEach-Object { Join-Path $_ 'AppData' })
    foreach ($drive in @($slow | Sort-Object { $_.DeviceID -ne $env:SystemDrive })) {
        $parts = @(, @($drive.DeviceID + '\'))
        if ($drive.DeviceID -eq $env:SystemDrive) {
            foreach ($folder in $appData) { [void]$skipFolders.Add($folder) }
            $parts += , $appData
        }
        $limit = if ($drive.DeviceID -eq $env:SystemDrive) { 40 } elseif ($drive.DriveType -eq 2) { 8 } else { 15 }
        $deadline = [DateTime]::UtcNow.AddSeconds($limit)
        [MacroAnalyser.Files]::TimedOut = $false
        foreach ($part in $parts) { $paths += [MacroAnalyser.Files]::Find($part, $pattern, $skipFolders, $deadline) }
        if ([MacroAnalyser.Files]::TimedOut) { $script:unsearched += $drive.DeviceID }
    }
    $paths | Sort-Object -Unique
}

function Test-MacroScripts {
    $script:unsearched = @()
    if ($MacroAnalyserScriptRoot) {
        $pattern = New-Object Text.RegularExpressions.Regex($scriptNames, 'IgnoreCase')
        $paths = [MacroAnalyser.Files]::Find(@($MacroAnalyserScriptRoot), $pattern, $skipFolders, [DateTime]::UtcNow.AddSeconds(30))
    } else { $paths = @(Get-ScriptFile) }

    $install = (Get-ItemProperty 'HKLM:\SOFTWARE\AutoHotkey', 'HKCU:\SOFTWARE\AutoHotkey' -ErrorAction SilentlyContinue).InstallDir | Select-Object -First 1
    $scripts = foreach ($path in $paths) {
        $file = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not $file -or $file.Name -eq 'WindowSpy.ahk') { continue }
        if ($install -and $path.StartsWith("$install\UX\", [StringComparison]::OrdinalIgnoreCase)) { continue }
        $activity = $null
        if ($file.Extension -match '^\.(ahk|ahk1|ahk2|ah1|ah2|au3)$') {
            $activity = Get-ScriptActivity (Read-SharedText $path)
            if (-not $activity) { continue }
        }
        [pscustomobject]@{ File = $file; Activity = $activity; Minecraft = $activity -and $activity.Minecraft; Hash = (Get-FileHash -LiteralPath $path -Algorithm MD5).Hash }
    }
    $shown = @{}
    foreach ($script in @($scripts | Sort-Object @{ Expression = 'Minecraft'; Descending = $true }, @{ Expression = { $_.File.LastWriteTime }; Descending = $true })) {
        if ($shown.ContainsKey($script.Hash)) { continue }
        $shown[$script.Hash] = $true
        $copies = @($scripts | Where-Object { $_.Hash -eq $script.Hash } | ForEach-Object { $_.File.FullName })
        $source = if (-not $script.Activity) { 'Recorded macro' } elseif ($script.File.Extension -eq '.au3') { 'AutoIt' } else { 'AutoHotkey' }
        $detail = $copies + "Changed $(Format-Time $script.File.LastWriteTime)"
        if ($script.Minecraft) { $detail += 'Mentions Minecraft' }
        if ($script.Activity) { $detail += @($script.Activity.Lines | Select-Object -First 8) }
        Add-Finding 'Macro script on this PC' $source $script.File.Name $detail
    }
    if ($unsearched) { Add-Finding 'Check by hand' 'Macro scripts' "Drive $($unsearched -join ' and ') is too big to search in full" @('Run as administrator to search every file') }
}

function Test-CompiledScripts {
    $folders = foreach ($user in Get-UserFolder) {
        foreach ($name in 'Desktop', 'Downloads', 'Documents', 'OneDrive\Desktop', 'OneDrive\Documents', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') { Join-Path $user $name }
    }
    $folders = @($folders | Where-Object { Test-Path -LiteralPath $_ -ErrorAction SilentlyContinue })
    if (-not $folders) { return }
    $pattern = New-Object Text.RegularExpressions.Regex('\.exe$', 'IgnoreCase')
    foreach ($path in [MacroAnalyser.Files]::Find($folders, $pattern, $skipFolders, [DateTime]::UtcNow.AddSeconds(10))) {
        $file = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not $file -or $file.Length -gt 8MB -or $file.Length -lt 100KB) { continue }
        $detail = @($path, "Changed $(Format-Time $file.LastWriteTime)")
        if ([MacroAnalyser.Files]::IsAutoIt($path)) {
            Add-Finding 'Macro script on this PC' 'AutoIt' $file.Name ($detail + 'Compiled, so the script cannot be read')
            continue
        }
        $text = [MacroAnalyser.Files]::AutoHotkeyScript($path)
        if (-not $text -or -not [MacroAnalyser.Files]::Contains($path, [Text.Encoding]::Unicode.GetBytes('AutoHotkey'))) { continue }
        $activity = Get-ScriptActivity $text
        if ($activity) { Add-Finding 'Macro script on this PC' 'AutoHotkey' $file.Name ($detail + 'Compiled script' + @($activity.Lines | Select-Object -First 8)) }
    }
}

function Get-RunHistory {
    $folders = @{ '{6D809377-6AF0-444B-8957-A3773F02200E}' = $env:ProgramFiles; '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}
        '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $env:SystemRoot; '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = "$env:SystemRoot\System32" }
    foreach ($key in @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist' -ErrorAction SilentlyContinue)) {
        $count = $key.OpenSubKey('Count')
        if (-not $count) { continue }
        foreach ($name in $count.GetValueNames()) {
            $data = $count.GetValue($name)
            $chars = foreach ($c in $name.ToCharArray()) {
                if ($c -cmatch '[a-z]') { [char](97 + ([int]$c - 97 + 13) % 26) } elseif ($c -cmatch '[A-Z]') { [char](65 + ([int]$c - 65 + 13) % 26) } else { $c }
            }
            $path = -join $chars
            foreach ($guid in $folders.Keys) { $path = $path.Replace($guid, $folders[$guid]) }
            $time = $null
            if ($data -is [byte[]] -and $data.Length -ge 68) { $ticks = [BitConverter]::ToInt64($data, 60); if ($ticks -gt 0) { $time = [datetime]::FromFileTime($ticks) } }
            [pscustomobject]@{ Path = $path; Text = ''; Time = $time }
        }
    }
    $cache = Get-Item 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache' -ErrorAction SilentlyContinue
    if ($cache) {
        foreach ($name in $cache.GetValueNames()) {
            if ($name -match '^(.+\.exe)\.(FriendlyAppName|ApplicationCompany)$') { [pscustomobject]@{ Path = $matches[1]; Text = [string]$cache.GetValue($name); Time = $null } }
        }
    }
    $store = Get-Item 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store' -ErrorAction SilentlyContinue
    if ($store) { foreach ($name in $store.GetValueNames()) { [pscustomobject]@{ Path = $name; Text = ''; Time = $null } } }
    foreach ($key in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings' -ErrorAction SilentlyContinue)) {
        foreach ($name in $key.GetValueNames()) {
            $data = $key.GetValue($name)
            if ($data -is [byte[]] -and $data.Length -ge 8 -and $name -match '\\') { [pscustomobject]@{ Path = $name; Text = ''; Time = [datetime]::FromFileTime([BitConverter]::ToInt64($data, 0)) } }
        }
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($user in Get-UserFolder) {
        foreach ($file in @(Get-ChildItem -Path (Join-Path $user 'AppData\Roaming\Microsoft\Windows\Recent\*.lnk') -File -ErrorAction SilentlyContinue)) {
            $target = try { $shell.CreateShortcut($file.FullName).TargetPath } catch { }
            if ($target -match "$scriptNames|\.exe$") { [pscustomobject]@{ Path = $target; Text = ''; Time = $file.LastWriteTime } }
        }
    }
    $store = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' -ErrorAction SilentlyContinue).AppCompatCache
    if ($store) {
        foreach ($path in [MacroAnalyser.Traces]::Paths($store, @('.exe'))) { if ($path -match '^[A-Za-z]:\\') { [pscustomobject]@{ Path = $path; Text = ''; Time = $null } } }
    }
    foreach ($line in @(Get-Content "$env:SystemRoot\appcompat\pca\PcaAppLaunchDic.txt" -ErrorAction SilentlyContinue)) {
        if ($line -match '^(.+)\|(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)') { [pscustomobject]@{ Path = $matches[1]; Text = ''; Time = ConvertFrom-UtcText $matches[2] } }
    }
    foreach ($user in Get-UserFolder) {
        foreach ($file in @(Get-ChildItem -Path (Join-Path $user 'AppData\Roaming\Microsoft\Windows\Recent\*Destinations\*Destinations-ms') -File -ErrorAction SilentlyContinue)) {
            foreach ($path in [MacroAnalyser.Traces]::Paths([IO.File]::ReadAllBytes($file.FullName), $scriptExtensions)) { if ($path -match '^[A-Za-z]:\\') { [pscustomobject]@{ Path = $path; Text = ''; Time = $null } } }
        }
    }
    foreach ($key in @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU' -ErrorAction SilentlyContinue | Where-Object { $scriptExtensions -contains ('.' + $_.PSChildName.TrimStart('.')) })) {
        foreach ($name in $key.GetValueNames()) {
            $data = $key.GetValue($name)
            if ($data -isnot [byte[]] -or $name -match 'MRUList') { continue }
            foreach ($path in [MacroAnalyser.Traces]::Paths($data, $scriptExtensions)) { [pscustomobject]@{ Path = ($path -split '\\')[-1]; Text = ''; Time = $null } }
        }
    }
    foreach ($file in @(Get-ChildItem "$env:SystemRoot\Prefetch\*.pf" -ErrorAction SilentlyContinue)) {
        $by = $file.Name -replace '-[0-9A-F]{8}\.pf$', ''
        [pscustomobject]@{ Path = $by; Text = ''; Time = $file.LastWriteTime }
        $data = $null
        try { $data = [MacroAnalyser.Traces]::Prefetch([IO.File]::ReadAllBytes($file.FullName)) } catch { }
        if (-not $data -or $data.Length -lt 200) { continue }
        $ran = [BitConverter]::ToInt64($data, 0x80)
        $ran = if ($ran -gt 0) { [datetime]::FromFileTime($ran) }
        foreach ($path in [MacroAnalyser.Traces]::Paths($data, $scriptExtensions)) {
            [pscustomobject]@{ Path = $path -replace '^\\VOLUME\{[^}]+\}', $env:SystemDrive; Text = ''; Time = $ran; By = $by }
        }
    }
}

function Test-MacroProgramHistory {
    $programs = @{}
    $uninstall = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    foreach ($entry in @(Get-ItemProperty $uninstall -ErrorAction SilentlyContinue)) {
        $name = Get-MacroProgramName @($entry.DisplayName)
        if ($name) {
            if (-not $programs.ContainsKey($name)) { $programs[$name] = @() }
            $programs[$name] += "Installed as $($entry.DisplayName)"
        }
    }
    $runs = @{}
    $install = (Get-ItemProperty 'HKLM:\SOFTWARE\AutoHotkey', 'HKCU:\SOFTWARE\AutoHotkey' -ErrorAction SilentlyContinue).InstallDir | Select-Object -First 1
    foreach ($run in @(Get-RunHistory)) {
        $leaf = [IO.Path]::GetFileNameWithoutExtension(($run.Path -split '\\')[-1])
        $name = Get-MacroProgramName @($leaf, $run.Text)
        if (-not $name -and $run.Path -match $scriptNames) { $name = 'Macro script' }
        if (-not $name) { continue }
        if ($install -and $run.Path.StartsWith("$install\UX\", [StringComparison]::OrdinalIgnoreCase)) { continue }
        $key = "$name|$(($run.Path -split '\\')[-1])".ToLower()
        if (-not $runs.ContainsKey($key)) { $runs[$key] = [pscustomobject]@{ Name = $name; Path = $run.Path; Time = $run.Time; By = @() } }
        if ($run.By -and $runs[$key].By -notcontains $run.By) { $runs[$key].By += $run.By }
        if ($run.Path.Length -gt $runs[$key].Path.Length) { $runs[$key].Path = $run.Path }
        if ($run.Time -and (-not $runs[$key].Time -or $run.Time -gt $runs[$key].Time)) { $runs[$key].Time = $run.Time }
    }
    foreach ($run in @($runs.Values | Where-Object { $_.Name -eq 'Macro script' } | Sort-Object Time -Descending)) {
        if ($run.Path -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $run.Path -ErrorAction SilentlyContinue)) { continue }
        if ($run.Path -notmatch '\\' -and @($runs.Values | Where-Object { $_.Path -match '\\' -and ($_.Path -split '\\')[-1] -eq $run.Path }).Count) { continue }
        $when = if ($run.Time) { "Last used $(Format-Time $run.Time)" } else { 'Time not recorded' }
        Add-Finding 'Deleted or renamed file' 'Script that was opened before' ($run.Path -split '\\')[-1] @($run.Path, $when, $(if ($run.By) { 'Opened by ' + ($run.By -join ', ') }))
    }
    foreach ($run in @($runs.Values | Where-Object { $_.Name -ne 'Macro script' } | Sort-Object Time -Descending)) {
        $gone = ''
        if ($run.Path -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $run.Path -ErrorAction SilentlyContinue)) { $gone = ', file is gone' }
        $when = if ($run.Time) { "last used $(Format-Time $run.Time)" } else { 'time not recorded' }
        if (-not $programs.ContainsKey($run.Name)) { $programs[$run.Name] = @() }
        $programs[$run.Name] += "$($run.Path), $when$gone"
    }
    foreach ($name in @($programs.Keys | Sort-Object)) {
        Add-Finding 'Macro program on this PC' $name 'Installed or run before' @($programs[$name] | Select-Object -Unique -First 12)
    }
}

function Test-InputDrivers {
    $usual = 'mouclass', 'kbdclass'
    $known = @{ 'mouse' = 'Interception, used to send fake clicks'; 'keyboard' = 'Interception, used to send fake keys'; 'rawaccel' = 'Raw Accel, changes mouse speed only' }
    foreach ($class in @(@{ Name = 'mouse'; Id = '{4d36e96f-e325-11ce-bfc1-08002be10318}' }, @{ Name = 'keyboard'; Id = '{4d36e96b-e325-11ce-bfc1-08002be10318}' })) {
        $key = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$($class.Id)" -ErrorAction SilentlyContinue
        foreach ($filter in @($key.UpperFilters) + @($key.LowerFilters)) {
            if (-not $filter -or $usual -contains $filter) { continue }
            $what = if ($known.ContainsKey($filter)) { $known[$filter] } else { 'Not part of Windows' }
            Add-Finding 'Check by hand' 'Input driver' "$filter on the $($class.Name)" @($what)
        }
    }
}

function Test-RecycleBin {
    $drives = if ($MacroAnalyserRecycleBin) { @($MacroAnalyserRecycleBin) } else { @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 3' | ForEach-Object { "$($_.DeviceID)\`$Recycle.Bin" }) }
    foreach ($bin in $drives) {
        foreach ($file in @(Get-ChildItem -Path "$bin\*\`$I*" -File -Force -ErrorAction SilentlyContinue)) {
            $data = [IO.File]::ReadAllBytes($file.FullName)
            if ($data.Length -lt 30) { continue }
            $deleted = [datetime]::FromFileTime([BitConverter]::ToInt64($data, 16))
            $start = if ($data[0] -eq 2) { 28 } else { 24 }
            $path = [Text.Encoding]::Unicode.GetString($data, $start, $data.Length - $start).TrimEnd([char]0)
            $copy = Join-Path $file.DirectoryName ('$R' + $file.Name.Substring(2))
            $items = @(Get-Item -LiteralPath $copy -Force -ErrorAction SilentlyContinue)
            if ($items -and $items[0].PSIsContainer) { $items = @(Get-ChildItem -LiteralPath $copy -Recurse -File -Force -ErrorAction SilentlyContinue) }
            foreach ($item in $items) {
                $name = if ($items.Count -gt 1 -or $item.FullName -ne $copy) { $path + $item.FullName.Substring($copy.Length) } else { $path }
                $detail = @($name, "Deleted $(Format-Time $deleted)", 'Still in the Recycle Bin')
                if ($name -match $scriptNames) {
                    $activity = if ($item.Extension -match '^\.(ahk|ahk1|ahk2|ah1|ah2|au3)$') { Get-ScriptActivity (Read-SharedText $item.FullName) }
                    if ($activity) { if ($activity.Minecraft) { $detail += 'Mentions Minecraft' }; $detail += @($activity.Lines | Select-Object -First 8) }
                    Add-Finding 'Deleted or renamed file' 'Recycle Bin' ($name -split '\\')[-1] $detail
                } elseif ($name -match '\.exe$' -and (Get-MacroProgramName (@([IO.Path]::GetFileNameWithoutExtension($name)) + (Get-ExeTexts $item.FullName | Select-Object -Skip 1)))) {
                    Add-Finding 'Deleted or renamed file' 'Recycle Bin' ($name -split '\\')[-1] $detail
                }
            }
        }
    }
}

# Deleted files that can still be read off the drive
function Test-RemovedFiles {
    if (-not (Test-Admin)) { return 'admin' }
    $pattern = New-Object Text.RegularExpressions.Regex("$scriptNames|^Macros\.json(\.tmp)?$|^settings\.db-wal$|^script\.lua$|^(MacroDB|DeviceDB)\.db$", 'IgnoreCase')
    $shown = @{}
    foreach ($finding in @($findings | Where-Object { $_.Level -match '^Deleted macro|^Macro' })) { $shown["$($finding.Source)|$($finding.Title)"] = $true }
    try { $records = @([MacroAnalyser.Volume]::Deleted($env:SystemDrive, $pattern, 3000)) } catch { return 'unreadable' }
    foreach ($record in @($records | Sort-Object Time -Descending)) {
        if ($record.Name.StartsWith('$I')) { continue }
        $folder = if ($record.Folder -match '\$Recycle\.Bin') { 'the Recycle Bin' } elseif ($record.Folder) { $record.Folder } else { 'a folder that is also gone' }
        $detail = @("From $folder", "Last changed $(Format-Time $record.Time)")
        $text = if ($record.Content) { [Text.Encoding]::UTF8.GetString($record.Content) }
        if ($record.Name -match '\.(ahk|ahk1|ahk2|ah1|ah2|au3)$') {
            $activity = if ($text) { Get-ScriptActivity $text }
            if (-not $activity) { continue }
            $key = $record.Name + $text
            if ($shown.ContainsKey($key)) { continue }
            $shown[$key] = $true
            if ($activity.Minecraft) { $detail += 'Mentions Minecraft' }
            Add-Finding 'Deleted macro recovered' 'Read off the drive' $record.Name ($detail + @($activity.Lines | Select-Object -First 12))
        } elseif ($record.Name -eq 'script.lua' -and $text -and $record.Folder -match 'LGHUB') {
            if ($text -match 'PressMouseButton|PressAndRelease|PressKey|PlayMacro') { Add-LuaFinding $text @("From $folder", 'Read off the drive after it was deleted') $record.Time }
        } elseif ($record.Name -match '^Macros\.json' -and $text -and $record.Folder -match 'Glorious') {
            try { $list = (ConvertFrom-JsonText $text.TrimEnd([char]0))['macros'] } catch { continue }
            foreach ($item in @($list)) {
                $macro = Get-CoreMacro $item
                if (-not $macro -or $shown.ContainsKey($macro.Line)) { continue }
                $shown[$macro.Line] = $true
                Add-Finding 'Deleted macro recovered' 'Glorious Core' $macro.Name @($macro.Line, "Saved $(Format-Time $record.Time)", 'Read off the drive after it was deleted')
            }
        } elseif ($record.Name -eq 'settings.db-wal' -and $record.Content -and $record.Folder -match 'LGHUB') {
            $log = Join-Path $tempFolder 'removed.log'
            [IO.File]::WriteAllBytes($log, $record.Content)
            try { $versions = @(Get-GHubVersion (Join-Path $record.Folder 'settings.db') $log) } catch { continue }
            foreach ($version in $versions) {
                if ($version.Text -notmatch '"sequence"|BUTTON_DOUBLE_CLICK|867e-0407') { continue }
                foreach ($macro in @(Get-GHubMacro (ConvertFrom-JsonText $version.Text))) {
                    if ($shown.ContainsKey("Logitech G HUB|$($macro.Name)")) { continue }
                    $shown["Logitech G HUB|$($macro.Name)"] = $true
                    Add-Finding 'Deleted macro recovered' 'Logitech G HUB' $macro.Name (@($macro.Buttons | ForEach-Object { "Was on $_" }) + $macro.Lines + @("Last seen $(Format-Time $version.Saved)", 'Read off the drive after it was deleted'))
                }
            }
        }
    }
}

# Deleted files, from the drive's change journal

function Test-DeletedFiles {
    if (-not (Test-Admin)) { return 'admin' }
    $pattern = New-Object Text.RegularExpressions.Regex("$scriptNames|^(MacroDB|DeviceDB)\.db$|^pro\.data$|^(settings\.db|script\.lua|Macros\.json)$|^(autohotkey|tinytask|.*auto ?clicker).*\.exe$", 'IgnoreCase')
    foreach ($drive in @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType = 3 and FileSystem = 'NTFS'")) {
        $seen = @{}
        $since = [MacroAnalyser.Volume]::JournalStart($drive.DeviceID)
        if ($drive.DeviceID -eq $env:SystemDrive -and $since -eq [datetime]::MinValue) {
            Add-Finding 'Check by hand' 'Drive history' 'File history on this drive is switched off' @('Windows keeps it on by default')
        } elseif ($drive.DeviceID -eq $env:SystemDrive -and $since -gt (Get-Date).AddHours(-6)) {
            Add-Finding 'Check by hand' 'Drive history' 'File history only goes back a short time' @("Starts $(Format-Time $since)", 'It may have been cleared')
        }
        foreach ($record in @([MacroAnalyser.Volume]::Changes($drive.DeviceID, $pattern, 0x1200) | Sort-Object Time -Descending)) {
            if ($record.Name -in 'settings.db', 'script.lua' -and $record.Folder -and $record.Folder -notmatch 'LGHUB') { continue }
            if ($record.Name -eq 'settings.db' -and -not $record.Folder) { continue }
            if ($record.Name.StartsWith('$I')) { continue }
            $what = if ($record.Reason -band 0x200) { 'Deleted' } else { 'Renamed' }
            $key = "$what|$($record.Folder)|$($record.Name)"
            if ($seen.ContainsKey($key) -or $seen.Count -ge 40) { continue }
            $seen[$key] = $true
            $folder = if ($record.Folder -match '\$Recycle\.Bin') { 'the Recycle Bin' } elseif ($record.Folder) { $record.Folder } else { 'a folder that is also gone' }
            Add-Finding 'Deleted or renamed file' 'Drive history' $record.Name @("$what $(Format-Time $record.Time)", "From $folder")
        }
    }
}

# Glorious

function Get-JsonMacro($Value, $Name = '', $Depth = 0) {
    if ($Depth -gt 25) { return }
    if ($Value -is [object[]]) { foreach ($item in $Value) { Get-JsonMacro $item $Name ($Depth + 1) }; return }
    if ($Value -isnot [Collections.IDictionary]) { return }
    foreach ($key in 'name', 'macroName', 'title', 'label', 'value') {
        if ($Value.ContainsKey($key) -and $Value[$key] -is [string] -and $Value[$key]) { $Name = $Value[$key]; break }
    }
    foreach ($key in @($Value.Keys)) {
        $child = $Value[$key]
        if ($child -is [object[]] -and $child.Count -ge 2 -and $key -match '(?i)event|action|step|sequence|content|record|input') {
            $steps = @(Get-JsonMacroSteps $child)
            if ($steps.Count -ge 2) {
                $id = foreach ($idKey in 'id', '_id', 'macroId', 'uuid', 'guid') { if ($Value.ContainsKey($idKey)) { [string]$Value[$idKey]; break } }
                $deleted = foreach ($deletedKey in '$$deleted', 'is_deleted', 'isDeleted', 'deleted') { if ($Value.ContainsKey($deletedKey) -and "$($Value[$deletedKey])" -match '^(True|1)$') { $true; break } }
                $mode = foreach ($modeKey in 'mode', 'repeatMode', 'playMode') { if ($Value.ContainsKey($modeKey)) { [string]$Value[$modeKey]; break } }
                [pscustomobject]@{ Id = [string]$id; Name = $Name; Steps = $steps; Mode = $mode; Deleted = [bool]$deleted }
                continue
            }
        }
        Get-JsonMacro $child $Name ($Depth + 1)
    }
}

function Get-JsonMacroSteps($Items) {
    $last = $null
    foreach ($item in $Items) {
        if ($item -isnot [Collections.IDictionary]) { return }
        $pressed = foreach ($key in 'inputName', 'keyName', 'displayName', 'key', 'keyIdentifier', 'button', 'code', 'scancode', 'Makecode') { if ($item.ContainsKey($key) -and $item[$key] -isnot [Collections.IDictionary]) { [string]$item[$key]; break } }
        $delay = foreach ($key in 'delay', 'ms', 'duration', 'durationMs') { if ($item.ContainsKey($key)) { [string]$item[$key]; break } }
        if (-not $pressed -and -not $delay) { continue }
        if ($item.ContainsKey('startTime') -and "$($item['startTime'])" -match '^[\d.]+$') {
            if ($null -ne $last -and $item['startTime'] -gt $last) { '{0:0} ms' -f ($item['startTime'] - $last) }
            $last = $item['startTime']
        }
        if ($pressed) {
            $type = if ($item['type'] -is [string]) { $item['type'].ToLower() } elseif ($null -ne $item['isDown']) { if ($item['isDown']) { 'down' } else { 'up' } }
            "$pressed $type".Trim()
        }
        if ($delay) { "$delay ms" }
    }
}

function Get-JsonBinding($Value, $Path = '', $Depth = 0) {
    if ($Depth -gt 25) { return }
    if ($Value -is [object[]]) { foreach ($item in $Value) { Get-JsonBinding $item $Path ($Depth + 1) }; return }
    if ($Value -isnot [Collections.IDictionary]) { return }
    foreach ($key in 'name', 'profileName', 'componentIdentifier', 'componentId', 'sourceIdentifier', 'buttonName', 'button', 'key', 'source') {
        if ($Value.ContainsKey($key) -and $Value[$key] -is [string] -and $Value[$key]) { $Path = "$Path $($Value[$key])".Trim() }
    }
    if ($Value.ContainsKey('macroId') -and $Value['macroId']) { [pscustomobject]@{ MacroId = [string]$Value['macroId']; Where = $Path } }
    foreach ($key in @($Value.Keys)) { Get-JsonBinding $Value[$key] $Path ($Depth + 1) }
}

function Get-JsonDocument($Path) {
    $text = Read-SharedText $Path
    if ($text.StartsWith('SQLite format 3')) {
        $copy = New-TempCopy $Path 'core.db'
        if (Test-Path -LiteralPath "$Path-wal") { [void](New-TempCopy "$Path-wal" 'core.db-wal') }
        foreach ($table in [MacroAnalyser.Sqlite]::Query($copy, "select name from sqlite_master where type = 'table'")) {
            foreach ($row in [MacroAnalyser.Sqlite]::Query($copy, "select * from [$($table['name'])]")) {
                $document = New-Object 'Collections.Generic.Dictionary[string,object]'
                foreach ($key in $row.Keys) {
                    $cell = $row[$key]
                    if ($cell -match '^\s*[\[{]') { try { $cell = ConvertFrom-JsonText $cell } catch { } }
                    $document[$key] = $cell
                }
                , $document
            }
        }
        Remove-Item (Join-Path $tempFolder 'core.db*') -Force -ErrorAction SilentlyContinue
        return
    }
    try { , (ConvertFrom-JsonText $text) }
    catch {
        foreach ($line in $text -split '\r?\n') {
            if ($line.Trim()) { try { , (ConvertFrom-JsonText $line) } catch { } }
        }
    }
}

function Add-JsonMacroFindings($Source, $Files) {
    $macros = @()
    $bindings = @()
    $removed = @{}
    foreach ($file in $Files) {
        foreach ($document in @(Get-JsonDocument $file.FullName)) {
            if ($document -is [Collections.IDictionary] -and $document.ContainsKey('$$deleted')) { $removed[[string]$document['_id']] = $true; continue }
            $macros += @(Get-JsonMacro $document | Select-Object *, @{ Name = 'File'; Expression = { $file } })
            $bindings += @(Get-JsonBinding $document)
        }
    }
    $shown = @{}
    [array]::Reverse($macros)
    foreach ($macro in $macros) {
        $key = if ($macro.Id) { $macro.Id } else { $macro.Name + ($macro.Steps -join ',') }
        if ($shown.ContainsKey($key)) { continue }
        $shown[$key] = $true
        $on = @($bindings | Where-Object { $macro.Id -and $_.MacroId -eq $macro.Id } | ForEach-Object { "Button $($_.Where)" } | Select-Object -Unique)
        $level = if ($macro.Deleted -or $removed.ContainsKey($macro.Id)) { 'Deleted macro recovered' } elseif ($on) { 'Macro on a button' } else { 'Macro saved, not on a button' }
        $mode = if ($macro.Mode) { "Mode $($macro.Mode)" }
        $title = if ($macro.Name) { $macro.Name } else { 'Unnamed macro' }
        Add-Finding $level $Source $title ($on + @($mode, (Format-Steps $macro.Steps), "File $($macro.File.FullName)", "Changed $(Format-Time $macro.File.LastWriteTime)"))
    }
    foreach ($binding in $bindings) {
        if (-not $shown.ContainsKey($binding.MacroId)) {
            $shown[$binding.MacroId] = $true
            Add-Finding 'Macro on a button' $Source 'Button set to a macro that was deleted' @("Button $($binding.Where)")
        }
    }
}

function Get-CoreMacro($Record) {
    if ($Record -isnot [Collections.IDictionary] -or $Record['schedule'] -isnot [Collections.IDictionary]) { return }
    $events = foreach ($entry in @($Record['schedule']['entries'])) {
        foreach ($action in @($entry['actions'])) {
            if ($action -isnot [Collections.IDictionary]) { continue }
            $name = ([string]$action['inputName']) -replace '^(Key|Digit)', '' -replace '^LeftButton$', 'left click' -replace '^RightButton$', 'right click' -replace '^MiddleButton$', 'middle click'
            [pscustomobject]@{ Time = [double]$action['startTime']; Text = "$name down" }
            [pscustomobject]@{ Time = [double]$action['endTime']; Text = "$name up" }
        }
    }
    $last = 0
    $steps = foreach ($event in @($events | Sort-Object Time)) {
        if ($event.Time -gt $last) { '{0:0} ms' -f ($event.Time - $last) }
        $last = $event.Time
        $event.Text
    }
    $repeat = switch ($Record['mode']) { 'RepeatWhileHolding' { 'Repeats while held: ' } 'Toggle' { 'Repeats until pressed again: ' } default { '' } }
    if (@($steps | Where-Object { $_ -match ' down$' }).Count -lt 2 -and -not $repeat) { return }
    [pscustomobject]@{ Id = [string]$Record['id']; Name = [string]$Record['name']; Line = $repeat + (Format-Steps $steps) }
}

function Get-CoreBinding($Profiles) {
    foreach ($entry in @($Profiles)) {
        if ($entry -isnot [Collections.IDictionary]) { continue }
        $number = if ($null -ne $entry['order']) { 1 + [int]$entry['order'] } else { '?' }
        $layers = $entry['layers']
        if ($layers -isnot [Collections.IDictionary]) { continue }
        foreach ($layer in @($layers.Keys)) {
            foreach ($bound in @($layers[$layer]['keybindingData']['boundKeys'])) {
                if ($bound -isnot [Collections.IDictionary] -or -not $bound['target']['macroId']) { continue }
                $button = ([string]$bound['componentIdentifier']) -creplace '([a-z])([A-Z])', '$1 $2'
                [pscustomobject]@{ MacroId = [string]$bound['target']['macroId']; Where = "$button, profile $number$(if ($layer -ne '0') { ', second layer' })" }
            }
        }
    }
}

# Macros still in the memory of Core, including ones deleted since it was opened.
function Get-CoreMemoryMacro {
    foreach ($process in @(Get-Process 'Glorious Core' -ErrorAction SilentlyContinue)) {
        foreach ($hit in [MacroAnalyser.Memory]::Values($process.Id, @('"schedule"'), 2000)) {
            if ($hit[0] -notmatch '"id":\s*"([^"]+)",\s*"name":\s*"([^"]*)",\s*"value":\s*\d+,\s*$') { continue }
            $id = $matches[1]
            $name = [MacroAnalyser.Files]::FromLatin1($matches[2])
            $mode = if ($hit[2] -match '"mode":\s*"(\w+)"') { $matches[1] }
            try { Get-CoreMacro @{ id = $id; name = $name; mode = $mode; schedule = ConvertFrom-JsonText $hit[1] } } catch { }
        }
    }
}

function Test-GloriousCore {
    $installed = $false
    $old = @()
    foreach ($user in Get-UserFolder) {
        foreach ($base in 'AppData\Roaming\Glorious Core', 'AppData\Local\Glorious Core') {
            $folder = Join-Path $user $base
            if (-not (Test-Path -LiteralPath $folder)) { continue }
            $installed = $true
            $old += @(Get-ChildItem -Path (Join-Path $folder 'userdata\*\data\*.db') -File -Force -ErrorAction SilentlyContinue)
            $store = Join-Path $folder 'datastore'
            if (-not (Test-Path -LiteralPath $store)) { continue }

            $bindings = @()
            foreach ($file in @(Get-ChildItem -Path (Join-Path $store 'DeviceProfiles.json') -File -Force -ErrorAction SilentlyContinue)) {
                $bindings += @(Get-CoreBinding (ConvertFrom-JsonText (Read-SharedText $file.FullName))['profiles'])
                $profileTime = $file.LastWriteTime
            }
            $shown = @{}
            foreach ($file in @(Get-ChildItem -Path (Join-Path $store 'Macros.json*') -File -Force -ErrorAction SilentlyContinue | Sort-Object { $_.Name.Length })) {
                try { $list = (ConvertFrom-JsonText (Read-SharedText $file.FullName))['macros'] } catch { continue }
                foreach ($record in @($list)) {
                    $macro = Get-CoreMacro $record
                    if (-not $macro -or $shown.ContainsKey($macro.Id)) { continue }
                    $shown[$macro.Id] = $true
                    $on = @($bindings | Where-Object { $_.MacroId -eq $macro.Id } | ForEach-Object { $_.Where })
                    $level = if ($file.Name -ne 'Macros.json') { 'Deleted macro recovered' } elseif ($on) { 'Macro on a button' } else { 'Macro saved, not on a button' }
                    Add-Finding $level 'Glorious Core' $macro.Name (@($on) + @($macro.Line, "Macro list saved $(Format-Time $file.LastWriteTime)"))
                }
                if ($file.Name -eq 'Macros.json' -and -not @($list | Where-Object { $_ }).Count -and $file.LastWriteTime -gt (Get-Date).AddMinutes(-30)) {
                    Add-Finding 'Check by hand' 'Glorious Core' 'The macro list is empty and was saved in the last 30 minutes' @("Saved $(Format-Time $file.LastWriteTime)")
                }
            }
            if (-not $MacroAnalyserUsers) {
                foreach ($macro in @(Get-CoreMemoryMacro)) {
                    if ($shown.ContainsKey($macro.Id)) { continue }
                    $shown[$macro.Id] = $true
                    $on = @($bindings | Where-Object { $_.MacroId -eq $macro.Id } | ForEach-Object { $_.Where })
                    Add-Finding 'Deleted macro recovered' 'Glorious Core' $macro.Name (@($on) + @($macro.Line, 'Found in the memory of Core, so it was deleted or changed after Core was last opened'))
                }
            }
            foreach ($binding in @($bindings | Where-Object { -not $shown.ContainsKey($_.MacroId) })) {
                Add-Finding 'Deleted macro recovered' 'Glorious Core' 'A button is still set to a macro that was deleted' @($binding.Where, "Buttons saved $(Format-Time $profileTime)", 'The mouse may still play it')
            }
        }
    }
    $shared = Join-Path $env:ProgramData 'Glorious Core\userdata'
    if (Test-Path -LiteralPath $shared) {
        $installed = $true
        $old += @(Get-ChildItem -LiteralPath $shared -Recurse -File -Force | Where-Object { $_.Extension -eq '.db' })
    }
    if (-not $installed) { return 'missing' }
    if ($old) { Add-JsonMacroFindings 'Older Glorious Core' $old }
}

function Test-GloriousOldSoftware {
    $installed = $false
    foreach ($user in Get-UserFolder) {
        foreach ($name in 'BY-COMBO2', 'BYCOMBO2', 'BYCOMBO-2', 'BY-COMBO', 'BYCOMBO') {
            foreach ($base in 'AppData\Roaming', 'AppData\Local') {
                $folder = Join-Path (Join-Path $user $base) $name
                if (-not (Test-Path -LiteralPath $folder)) { continue }
                $installed = $true
                foreach ($file in @(Get-ChildItem -LiteralPath $folder -Recurse -File -Force | Where-Object { $_.DirectoryName -match '\\mac(ro)?s?$' })) {
                    Add-Finding 'Macro saved, not on a button' 'Glorious and similar mice' $file.BaseName @($file.FullName, "Changed $(Format-Time $file.LastWriteTime)", 'Open the mouse software to see which button uses it')
                }
            }
        }
    }
    if (-not $installed) { 'missing' }
}

# Sinowealth mice, which includes the wired Model O and Model D.
function Test-GloriousMemory {
    $devices = @([MacroAnalyser.HidDevice]::List() | Where-Object { $_.Vendor -in 0x258A, 0x3794, 0x320F -or ($_.Vendor -eq 0x093A -and $_.Product -ge 0x8200 -and $_.Product -le 0x82FF) })
    if (-not $devices) { return 'missing' }
    $read = $false
    foreach ($info in @($devices | Where-Object { $_.Vendor -eq 0x258A -and $_.FeatureLength -ge 520 -and $_.UsagePage -ge 0xFF00 })) {
        $device = New-Object MacroAnalyser.HidDevice($info, $false)
        try {
            foreach ($memory in @(@{ Number = 1; Command = 0x12 }, @{ Number = 2; Command = 0x22 }, @{ Number = 3; Command = 0x32 })) {
                try {
                    $device.SetFeature([byte[]](5, $memory.Command, 0, 0, 0, 0))
                    $reply = $device.GetFeature(4, 520)
                } catch { break }
                if ($reply[1] -ne $memory.Command) { break }
                $read = $true
                for ($button = 0; $button -lt 20; $button++) {
                    $at = 8 + 4 * $button
                    $type = $reply[$at]
                    if ($type -eq 0x70) {
                        $mode = switch ($reply[$at + 2]) { 1 { "Plays $($reply[$at + 3]) times" } 2 { 'Repeats until a button is pressed' } 4 { 'Repeats while held' } default { '' } }
                        Add-Finding 'Macro on a button' 'Glorious mouse memory' $info.Name @("Button $($button + 1), memory profile $($memory.Number)", "Macro number $($reply[$at + 1])", $mode, 'This mouse does not let the steps be read')
                    } elseif ($type -eq 0x31 -and $reply[$at + 3] -ne 1) {
                        $count = if ($reply[$at + 3] -eq 0) { 'for as long as it is held' } else { "$($reply[$at + 3]) times" }
                        Add-Finding 'Macro on a button' 'Glorious mouse memory' $info.Name @("Button $($button + 1), memory profile $($memory.Number)", "Rapid fire, clicks $count")
                    }
                }
            }
        } finally { $device.Dispose() }
    }
    if (-not $read) { 'unreadable' }
}

# Other brands

function Test-Razer {
    $installed = $false
    foreach ($root in (Join-Path $env:ProgramData 'Razer\Synapse3\Accounts'), (Join-Path $env:ProgramData 'Razer\Razer Central\Accounts'), (Join-Path $env:ProgramData 'Razer\Synapse\Accounts')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $installed = $true
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -Filter *.xml)
        $profiles = ''
        foreach ($file in @($files | Where-Object { $_.DirectoryName -notmatch '\\Macros$' })) { $profiles += Read-SharedText $file.FullName }
        foreach ($file in @($files | Where-Object { $_.DirectoryName -match '\\Macros$' })) {
            $xml = New-Object Xml.XmlDocument
            $xml.XmlResolver = $null
            $xml.LoadXml((Read-SharedText $file.FullName))
            $events = $xml.SelectNodes("//*[local-name()='MacroEvent']")
            if ($events.Count -lt 2) { continue }
            $nameNode = $xml.SelectSingleNode("//*[local-name()='Name']")
            $guidNode = $xml.SelectSingleNode("//*[translate(local-name(),'GUID','guid')='guid']")
            $name = if ($nameNode) { $nameNode.InnerText } else { $file.BaseName }
            $guid = if ($guidNode) { $guidNode.InnerText } else { $file.BaseName }
            $used = $guid -and $profiles.IndexOf($guid, [StringComparison]::OrdinalIgnoreCase) -ge 0
            Add-Finding $(if ($used) { 'Macro on a button' } else { 'Macro saved, not on a button' }) 'Razer Synapse 3' $name @("$($events.Count) steps", $file.FullName, "Changed $(Format-Time $file.LastWriteTime)")
        }
    }
    foreach ($user in Get-UserFolder) {
        $folder = Join-Path $user 'AppData\Local\Razer\RazerAppEngine\User Data'
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        $installed = $true
        $detail = @('Open Synapse, look at the Macro tab, then at each mouse button')
        foreach ($store in @(Get-ChildItem -Path (Join-Path $folder '*\IndexedDB\https_apps.razer.com_0.indexeddb.leveldb') -Directory -ErrorAction SilentlyContinue)) {
            $newest = Get-ChildItem -LiteralPath $store.FullName -File | Sort-Object LastWriteTime | Select-Object -Last 1
            $hasMacros = @(Get-ChildItem -LiteralPath $store.FullName -File | Where-Object { $_.Extension -in '.log', '.ldb' -and [MacroAnalyser.Files]::Contains($_.FullName, [Text.Encoding]::ASCII.GetBytes('macroEvents')) }).Count -gt 0
            if ($hasMacros) { $detail += 'Macro data is saved on this PC' }
            $detail += "Settings changed $(Format-Time $newest.LastWriteTime)"
        }
        foreach ($log in @(Get-ChildItem -Path (Join-Path $folder 'Logs\*macro*.log') -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3)) {
            $detail += "Macro log $($log.Name) changed $(Format-Time $log.LastWriteTime)"
            $names = @([regex]::Matches((Read-SharedText $log.FullName), '"Name":\["([^"]+)"\]') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique -Last 10)
            if ($names) { $detail += 'Macros named in the log: ' + ($names -join ', ') }
        }
        Add-Finding 'Check by hand' 'Razer Synapse 4' 'Macros have to be checked in the program' $detail
    }
    if (-not $installed) { 'missing' }
}

function Test-SteelSeries {
    $root = Join-Path $env:ProgramData 'SteelSeries'
    if (-not (Test-Path -LiteralPath $root)) { return 'missing' }
    foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -Filter *.db -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\(sonar|moments|3dat)\\' })) {
        $copy = New-TempCopy $file.FullName 'steel.db'
        if (Test-Path -LiteralPath "$($file.FullName)-wal") { [void](New-TempCopy "$($file.FullName)-wal" 'steel.db-wal') }
        foreach ($table in [MacroAnalyser.Sqlite]::Query($copy, "select name from sqlite_master where type = 'table' and name like '%macro%'")) {
            foreach ($row in [MacroAnalyser.Sqlite]::Query($copy, "select * from [$($table['name'])]")) {
                $name = foreach ($key in 'name', 'title', 'id') { if ($row[$key]) { $row[$key]; break } }
                $level = if ($row['is_deleted'] -eq '1') { 'Deleted macro recovered' } else { 'Macro saved, not on a button' }
                Add-Finding $level 'SteelSeries GG' $name @("Table $($table['name']) in $($file.FullName)", "Changed $(Format-Time $file.LastWriteTime)")
            }
        }
        Remove-Item (Join-Path $tempFolder 'steel.db*') -Force -ErrorAction SilentlyContinue
    }
    Add-Finding 'Check by hand' 'SteelSeries GG' 'Macros have to be checked in the program' @('Open GG, Engine, the mouse, then the macro editor')
}

# Layout from the X11 driver. Other models keep the same file but may differ.
function Test-AttackShark {
    $folders = @()
    foreach ($base in $env:ProgramFiles, ${env:ProgramFiles(x86)}) { $folders += @(Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'attack ?shark' } | ForEach-Object { $_.FullName }) }
    $uninstall = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $folders += @(Get-ItemProperty $uninstall -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'attack ?shark' -and $_.InstallLocation } | ForEach-Object { $_.InstallLocation.TrimEnd('\') })
    $folders = @($folders | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
    if (-not $folders) { return 'missing' }
    foreach ($folder in $folders) {
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Recurse -File -Filter pro.data -ErrorAction SilentlyContinue)) {
            $data = [IO.File]::ReadAllBytes((New-TempCopy $file.FullName 'pro.data'))
            if ($file.Directory.Name -ne 'ms_4' -or $data.Length -lt 4 + 6 * 0x80E0) {
                Add-Finding 'Check by hand' 'Attack Shark' 'This model cannot be read yet' @($file.FullName, "Changed $(Format-Time $file.LastWriteTime)", 'Open the driver and look at each button')
                continue
            }
            for ($number = 0; $number -lt 6; $number++) {
                for ($slot = 0; $slot -lt 18; $slot++) {
                    $at = 4 + $number * 0x80E0 + 0x9A0 + $slot * 0x4F8
                    if ($at + 0x4F8 -gt $data.Length) { break }
                    $count = [BitConverter]::ToInt32($data, $at + 0x44)
                    if ($data[$at + 1] -ne 0x11 -or $count -lt 1 -or $count -gt 50) { continue }
                    Add-Finding 'Macro on a button' 'Attack Shark' "Button $($slot + 1), profile $($number + 1)" @("$count steps", "Changed $(Format-Time $file.LastWriteTime)")
                }
            }
        }
    }
}

$otherBrands = @(
    @{ Name = 'Corsair iCUE'; Paths = 'AppData\Roaming\Corsair' }
    @{ Name = 'Roccat Swarm'; Paths = 'AppData\Roaming\ROCCAT\SWARM\macro' }
    @{ Name = 'Redragon'; Paths = 'AppData\Roaming\REDRAGON' }
    @{ Name = 'ASUS Armoury'; Paths = 'Documents\ASUS\ROG\ROG Armoury\common\Macro' }
    @{ Name = 'Cooler Master'; Paths = 'AppData\Roaming\CoolerMaster' }
    @{ Name = 'Bloody'; Paths = "${env:ProgramFiles(x86)}\Bloody7" }
    @{ Name = 'Krom Kolt'; Paths = 'AppData\Local\VirtualStore\Program Files (x86)\KROM KOLT\Config' }
)

function Test-OtherBrands {
    $found = $false
    foreach ($brand in $otherBrands) {
        $folders = if ([IO.Path]::IsPathRooted($brand.Paths)) { @($brand.Paths) } else { @(Get-UserFolder | ForEach-Object { Join-Path $_ $brand.Paths }) }
        foreach ($folder in $folders) {
            if (-not (Test-Path -LiteralPath $folder -ErrorAction SilentlyContinue)) { continue }
            $found = $true
            $newest = Get-ChildItem -LiteralPath $folder -Recurse -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
            $detail = @('Open the program and look at the macro list and each button')
            if ($newest) { $detail += "$($newest.FullName) changed $(Format-Time $newest.LastWriteTime)" }
            Add-Finding 'Check by hand' $brand.Name 'Mouse software is on this PC' $detail
        }
    }
    if (-not $found) { 'missing' }
}

$vendors = @{ '046D' = 'Logitech'; '1532' = 'Razer'; '1038' = 'SteelSeries'; '258A' = 'Glorious or another Sinowealth mouse'; '3794' = 'Glorious'; '093A' = 'PixArt, used by Glorious wireless'
    '1D57' = 'Attack Shark or another Xenta mouse'; '1B1C' = 'Corsair'; '1E7D' = 'Roccat'; '09DA' = 'A4Tech or Bloody'; '0B05' = 'ASUS'; '2516' = 'Cooler Master'; '0951' = 'HyperX'; '03F0' = 'HP or HyperX' }

function Test-UnpluggedMice {
    $mice = @(Get-PnpDevice -Class Mouse -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'VID_[0-9A-F]{4}&PID_[0-9A-F]{4}' -and $_.InstanceId -notmatch 'VID_046D&PID_C231' })
    $here = @{}
    foreach ($mouse in @($mice | Where-Object { $_.Present })) { if ($mouse.InstanceId -match 'VID_([0-9A-F]{4})&PID_([0-9A-F]{4})') { $here[$matches[0]] = $true } }
    $names = @([MacroAnalyser.HidDevice]::List() | ForEach-Object { $_.Name } | Where-Object { $_ } | Select-Object -Unique)
    $latest = @{}
    foreach ($mouse in @($mice | Where-Object { -not $_.Present })) {
        [void]($mouse.InstanceId -match 'VID_([0-9A-F]{4})&PID_([0-9A-F]{4})')
        $id = $matches[0]
        $vendor = $matches[1]
        if ($here.ContainsKey($id)) { continue }
        $removed = (Get-PnpDeviceProperty -InstanceId $mouse.InstanceId -KeyName DEVPKEY_Device_LastRemovalDate -ErrorAction SilentlyContinue).Data
        if ($removed -isnot [datetime] -or $removed -lt (Get-Date).AddDays(-7)) { continue }
        if (-not $latest.ContainsKey($id) -or $removed -gt $latest[$id].Time) { $latest[$id] = [pscustomobject]@{ Time = $removed; Vendor = $vendor } }
    }
    foreach ($id in @($latest.Keys)) {
        $brand = if ($vendors.ContainsKey($latest[$id].Vendor)) { $vendors[$latest[$id].Vendor] } else { 'Unknown brand' }
        $serial = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\USB\$id" -ErrorAction SilentlyContinue | Select-Object -First 1
        $name = if ($serial) { (Get-PnpDeviceProperty -InstanceId "USB\$id\$($serial.PSChildName)" -KeyName DEVPKEY_Device_BusReportedDeviceDesc -ErrorAction SilentlyContinue).Data }
        if ($name -and $names -contains $name) { continue }
        Add-Finding 'Check by hand' 'Unplugged mouse or cable' $(if ($name) { $name } else { $brand }) @("Unplugged $(Format-Time $latest[$id].Time)", "$brand, $id")
    }
}

function Test-WebDrivers {
    foreach ($user in Get-UserFolder) {
        foreach ($base in 'AppData\Local\Google\Chrome\User Data\*', 'AppData\Local\Microsoft\Edge\User Data\*', 'AppData\Local\BraveSoftware\Brave-Browser\User Data\*', 'AppData\Roaming\Opera Software\Opera*') {
            foreach ($file in @(Get-ChildItem -Path (Join-Path $user "$base\Preferences") -File -ErrorAction SilentlyContinue)) {
                $text = Read-SharedText $file.FullName
                if ($text -notmatch '"hid_chooser_data"\s*:\s*\{\s*"') { continue }
                $sites = (ConvertFrom-JsonText $text)['profile']['content_settings']['exceptions']['hid_chooser_data']
                foreach ($site in @($sites.Keys)) {
                    $detail = @()
                    $objects = $sites[$site]['setting']['chosen-objects']
                    foreach ($object in @($objects | Where-Object { $_ })) { $detail += "Device $($object['name'])" }
                    $ticks = 0L
                    if ([long]::TryParse([string]$sites[$site]['last_modified'], [ref]$ticks) -and $ticks -gt 0) { $detail += "Allowed $(Format-Time ([datetime]::FromFileTime($ticks * 10)))" }
                    Add-Finding 'Check by hand' 'Web driver' ($site -replace ',.*$', '' -replace ':443$', '') ($detail + 'This site can change a mouse or keyboard from the browser')
                }
            }
        }
    }
}

# Mouse button test

$buttonTestCode = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace MacroAnalyser
{
    public class InputEvent
    {
        public double Time;
        public string Name;
        public bool Down;
        public string Device;
    }

    public class ButtonTest : Form
    {
        [StructLayout(LayoutKind.Sequential)]
        struct RawDevice { public ushort Page, Usage; public int Flags; public IntPtr Target; }

        [DllImport("user32", SetLastError = true)]
        static extern bool RegisterRawInputDevices(RawDevice[] devices, int count, int size);
        [DllImport("user32")]
        static extern int GetRawInputData(IntPtr input, int command, byte[] data, ref int size, int header);
        [DllImport("user32", CharSet = CharSet.Unicode)]
        static extern int GetRawInputDeviceInfoW(IntPtr device, int command, StringBuilder data, ref int size);

        public static readonly Dictionary<string, string> Brands = new Dictionary<string, string>();

        static string Brand(string device)
        {
            string brand;
            return device.StartsWith("VID_") && Brands.TryGetValue(device.Substring(4, 4), out brand) ? brand : device;
        }

        readonly Stopwatch watch = Stopwatch.StartNew();
        readonly Timer timer = new Timer();
        readonly Label list = new Label();
        readonly List<InputEvent> current = new List<InputEvent>();
        readonly HashSet<string> held = new HashSet<string>();
        readonly List<string> lines = new List<string>();
        public readonly List<string> Suspicious = new List<string>();
        public int Presses;

        public ButtonTest()
        {
            Text = "Macro Analyser mouse button test";
            ClientSize = new Size(760, 520);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(24, 24, 24);
            ForeColor = Color.White;
            Font = new Font("Segoe UI", 11);
            Label help = new Label();
            help.Text = "Press each mouse button once, then wait a second.\nAfter that, hold each button for two seconds.\nEvery press should show as one press. Close this window when done.";
            help.SetBounds(20, 15, 720, 80);
            list.SetBounds(20, 105, 720, 400);
            list.Font = new Font("Consolas", 10);
            list.ForeColor = Color.Gainsboro;
            Controls.Add(help);
            Controls.Add(list);
            timer.Interval = 100;
            timer.Tick += delegate { if (current.Count > 0 && held.Count == 0 && watch.Elapsed.TotalMilliseconds - current[current.Count - 1].Time > 600) Finish(); };
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            RawDevice[] devices = new RawDevice[2];
            devices[0].Page = 1; devices[0].Usage = 2; devices[0].Target = Handle;
            devices[1].Page = 1; devices[1].Usage = 6; devices[1].Target = Handle;
            RegisterRawInputDevices(devices, 2, Marshal.SizeOf(typeof(RawDevice)));
            timer.Start();
        }

        protected override bool ProcessCmdKey(ref Message message, Keys key) { return true; }

        protected override void WndProc(ref Message message)
        {
            if (message.Msg == 0xFF) Read(message.LParam);
            base.WndProc(ref message);
        }

        static string DeviceName(IntPtr device)
        {
            if (device == IntPtr.Zero) return "a program";
            int size = 512;
            StringBuilder text = new StringBuilder(size);
            GetRawInputDeviceInfoW(device, 0x20000007, text, ref size);
            string path = text.ToString().ToUpperInvariant();
            if (path.Contains("VID_046D&PID_C231") || path.Contains("VID_046D&PID_C232")) return "G HUB";
            int at = path.IndexOf("VID_");
            return at >= 0 && path.Length >= at + 17 ? path.Substring(at, 17) : "a device";
        }

        void Read(IntPtr input)
        {
            int header = IntPtr.Size == 8 ? 24 : 16, size = 0;
            GetRawInputData(input, 0x10000003, null, ref size, header);
            byte[] data = new byte[size];
            if (GetRawInputData(input, 0x10000003, data, ref size, header) <= 0) return;
            int type = BitConverter.ToInt32(data, 0);
            IntPtr handle = IntPtr.Size == 8 ? new IntPtr(BitConverter.ToInt64(data, 8)) : new IntPtr(BitConverter.ToInt32(data, 8));
            if (type == 0)
            {
                int flags = BitConverter.ToUInt16(data, header + 4);
                string[] names = { "left click", "right click", "middle click", "back", "forward" };
                for (int i = 0; i < names.Length; i++)
                {
                    if ((flags & (1 << (2 * i))) != 0) Add(names[i], true, handle);
                    if ((flags & (2 << (2 * i))) != 0) Add(names[i], false, handle);
                }
            }
            else if (type == 1)
            {
                string key = ((Keys)BitConverter.ToUInt16(data, header + 6)).ToString();
                Add(key + " key", (BitConverter.ToUInt16(data, header + 2) & 1) == 0, handle);
            }
        }

        void Add(string name, bool down, IntPtr handle)
        {
            string device = DeviceName(handle);
            string id = name + "|" + device;
            if (down && !held.Add(id)) return;
            if (!down) held.Remove(id);
            InputEvent item = new InputEvent();
            item.Time = watch.Elapsed.TotalMilliseconds;
            item.Name = name;
            item.Down = down;
            item.Device = device;
            current.Add(item);
            if (current.Count >= 400) Finish();
        }

        void Finish()
        {
            Presses++;
            string problem;
            string text = Judge(current, out problem);
            if (problem != null) Suspicious.Add(text + ". " + problem);
            lines.Add(Presses + "  " + text + (problem == null ? "" : "\n   " + problem));
            while (lines.Count > 14) lines.RemoveAt(0);
            list.Text = string.Join("\n", lines.ToArray());
            current.Clear();
            held.Clear();
        }

        // Decides if one press of a button gave more than one press should.
        public static string Judge(IList<InputEvent> events, out string problem)
        {
            problem = null;
            List<InputEvent> downs = new List<InputEvent>();
            HashSet<string> names = new HashSet<string>(), sources = new HashSet<string>();
            bool mouse = false, key = false;
            foreach (InputEvent item in events)
            {
                sources.Add(item.Device);
                if (!item.Down) continue;
                downs.Add(item);
                names.Add(item.Name);
                if (item.Name.EndsWith(" key")) key = true; else mouse = true;
            }
            List<string> shown = new List<string>();
            foreach (string source in sources) shown.Add(Brand(source));
            string text = string.Join(" + ", new List<string>(names).ToArray()) + (downs.Count == 1 ? "" : ", " + downs.Count + " presses") + ", from " + string.Join(" and ", shown.ToArray());
            if (sources.Contains("a program")) problem = "Sent by a program, not a mouse or keyboard";
            else if (sources.Contains("G HUB")) problem = "Sent by a G HUB macro or rebind";
            if (downs.Count < 2) return text;

            double shortest = double.MaxValue, total = 0;
            for (int i = 1; i < downs.Count; i++)
            {
                double gap = downs[i].Time - downs[i - 1].Time;
                shortest = Math.Min(shortest, gap);
                total += gap;
            }
            double average = total / (downs.Count - 1), spread = 0;
            for (int i = 1; i < downs.Count; i++) spread += Math.Pow(downs[i].Time - downs[i - 1].Time - average, 2);
            spread = Math.Sqrt(spread / (downs.Count - 1));
            text += string.Format(System.Globalization.CultureInfo.InvariantCulture, ", {0:0} ms apart, varies by {1:0.0} ms", average, spread);
            if (problem != null) return text;
            double even = downs.Count == 3 ? 1 : downs.Count == 4 ? 2 : 4;
            if (mouse && key && sources.Count == 1) problem = "One button gave both clicks and keys";
            else if (downs.Count >= 3 && average < 400 && spread < even) problem = "Timing is too even for a person";
            else if (downs.Count >= 3 && average < 45) problem = "Too fast for a person";
            else if (downs.Count >= 3 && average < 120) problem = "If the player pressed once, this is a macro. Press it once more to be sure";
            else if (downs.Count == 2 && shortest < 35) problem = "Two presses from one, either a macro or a worn switch";
            return text;
        }
    }
}
'@

function Start-ButtonTest {
    if (-not ('MacroAnalyser.ButtonTest' -as [type])) { Add-Type -TypeDefinition $buttonTestCode -ReferencedAssemblies System.Windows.Forms, System.Drawing }
    Write-Host 'The mouse button test is open in its own window' -ForegroundColor DarkGray
    foreach ($vendor in $vendors.Keys) { [MacroAnalyser.ButtonTest]::Brands[$vendor] = $vendors[$vendor] -replace ' or .*$|, used by .*$', '' }
    $test = New-Object MacroAnalyser.ButtonTest
    [void]$test.ShowDialog()
    $bad = @($test.Suspicious)
    if ($bad) { Add-Finding 'Macro on a button' 'Mouse button test' "$($bad.Count) of $($test.Presses) presses were not normal" @($bad | Select-Object -First 15) }
    $checks.Add([pscustomobject]@{ Name = "mouse button test, $($test.Presses) presses"; Status = $(if ($bad) { 'found' } elseif ($test.Presses) { 'clean' } else { 'skipped' }) })
}

# Report

function New-Line($Text = '', $Color = 'Gray', $Extra = '', $ExtraColor = 'DarkGray') {
    [pscustomobject]@{ Text = $Text; Color = $Color; Extra = $Extra; ExtraColor = $ExtraColor }
}

function Get-ReportLine {
    New-Line 'Macro Analyser' White "  $(Format-Time (Get-Date))"
    $macros = @($findings | Where-Object { $_.Level -in 'Macro running now', 'Macro on a button' }).Count
    $deleted = @($findings | Where-Object { $_.Level -in 'Deleted macro recovered', 'Deleted or renamed file' }).Count
    $other = $findings.Count - $macros - $deleted
    if ($findings.Count) { New-Line "$macros in use, $deleted deleted, $other to check" White }
    else { New-Line 'Nothing found' Green }
    New-Line
    foreach ($level in $levels) {
        $items = @($findings | Where-Object { $_.Level -eq $level.Name })
        if (-not $items) { continue }
        New-Line "$($level.Name) ($($items.Count))" $level.Color
        foreach ($item in $items) {
            New-Line
            New-Line "  $($item.Title)" White "  $($item.Source)"
            foreach ($line in $item.Detail) { New-Line "    $line" }
        }
        New-Line
    }
    $clean = @($checks | Where-Object { $_.Status -eq 'clean' } | ForEach-Object { $_.Name })
    $missing = @($checks | Where-Object { $_.Status -eq 'missing' } | ForEach-Object { $_.Name })
    $blind = @($checks | Where-Object { $_.Status -eq 'unreadable' } | ForEach-Object { $_.Name })
    if ($clean) { New-Line 'Nothing found in' Green; New-Line "  $($clean -join ', ')" DarkGray }
    if ($missing) { New-Line 'Not on this PC' Gray; New-Line "  $($missing -join ', ')" DarkGray }
    if ($blind) { New-Line 'Could not be read' Yellow; New-Line "  $($blind -join ', ')" DarkGray }
    if ($blind -match 'mouse memory') { New-Line '  Use the mouse button test for mice whose memory could not be read' DarkGray }
    if (-not (Test-Admin)) { New-Line 'Not run as administrator' Yellow; New-Line '  Deleted files and some history were not checked' DarkGray }
}

function Show-Report {
    Write-Host ("`r".PadRight(61) + "`r") -NoNewline
    Write-Host ''
    foreach ($line in Get-ReportLine) {
        Write-Host $line.Text -ForegroundColor $line.Color -NoNewline
        Write-Host $line.Extra -ForegroundColor $line.ExtraColor
    }
    Write-Host ''
}

function Save-Report {
    $path = Join-Path ([Environment]::GetFolderPath('Desktop')) ('MacroAnalyser ' + (Get-Date -Format 'yyyy-MM-dd HH-mm') + '.txt')
    Get-ReportLine | ForEach-Object { $_.Text + $_.Extra } | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Host "Saved to $path"
}

function Start-MacroAnalyser {
    if ($PSVersionTable.PSEdition -eq 'Core') { Write-Host 'Run this in Windows PowerShell, the one that comes with Windows'; return }
    Add-Type -AssemblyName System.Web.Extensions
    if (-not ('MacroAnalyser.Sqlite' -as [type])) { Add-Type -TypeDefinition $nativeCode }
    [void](New-Item -ItemType Directory -Path $tempFolder -Force)
    try {
        Invoke-Check 'Running macro programs' { Test-RunningMacroPrograms }
        Invoke-Check 'Logitech G HUB' { Test-GHub }
        Invoke-Check 'Logitech Gaming Software' { Test-LogitechGamingSoftware }
        Invoke-Check 'Logitech mouse memory' { Test-LogitechMemory }
        Invoke-Check 'Glorious Core' { Test-GloriousCore }
        Invoke-Check 'Older Glorious software' { Test-GloriousOldSoftware }
        Invoke-Check 'Glorious mouse memory' { Test-GloriousMemory }
        Invoke-Check 'Razer Synapse' { Test-Razer }
        Invoke-Check 'SteelSeries GG' { Test-SteelSeries }
        Invoke-Check 'Attack Shark' { Test-AttackShark }
        Invoke-Check 'Other mouse software' { Test-OtherBrands }
        Invoke-Check 'Unplugged mice' { Test-UnpluggedMice }
        Invoke-Check 'Web drivers' { Test-WebDrivers }
        Invoke-Check 'Input drivers' { Test-InputDrivers }
        Invoke-Check 'Macro program history' { Test-MacroProgramHistory }
        Invoke-Check 'Compiled scripts' { Test-CompiledScripts }
        Invoke-Check 'Macro scripts' { Test-MacroScripts }
        Invoke-Check 'Recycle Bin' { Test-RecycleBin }
        Invoke-Check 'Removed files' { Test-RemovedFiles }
        Invoke-Check 'Deleted files' { Test-DeletedFiles }
    } finally {
        Remove-Item -LiteralPath $tempFolder -Recurse -Force -ErrorAction SilentlyContinue
    }
    Show-Report
    if ($MacroAnalyserNoPrompt) { return }
    while ($true) {
        $choice = Read-Host 'B for the mouse button test, S to save the report, Enter to close'
        if ($choice -eq 'b') { Start-ButtonTest; Show-Report }
        elseif ($choice -eq 's') { Save-Report }
        else { break }
    }
}

if (-not $MacroAnalyserNoRun) { Start-MacroAnalyser }
