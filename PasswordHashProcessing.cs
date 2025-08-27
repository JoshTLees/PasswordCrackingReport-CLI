
using System;
using System.Collections.Concurrent;
using System.Dynamic;
using System.Globalization;
using CsvHelper;

class UserData
{
    public string Username { get; set; }
    public string Hash { get; set; }
    public string Domain { get; set; }
    public string? Password { get; set; }
    public bool Broken { get; set; }
    public bool Enabled { get; set; } = false;
    public bool DomainAdmin { get; set; } = false;

    public UserData(string username, string hash, string domain)
    {
        Username = username;
        Hash = hash;
        Domain = domain;
    }

    public void ViewData()
    {
        Console.WriteLine($"Username: {Username}, Domain: {Domain}, Password: {Password}, Broken: {Broken}, Enabled: {Enabled}, DA: {DomainAdmin}");
    }

    public void ObfuscatePassword()
    {
        if (!String.IsNullOrEmpty(Password) && Password != "<< Not Yet Broken >>" && Password != "**blank**")
        {
            if (Password.Length > 4)
            {
                Password = Password.Substring(0, 2) + new string('*', Password.Length - 4) + Password.Substring(Password.Length - 2);
            }
            else if (Password.Length <= 4 && Password.Length > 2)
            {
                Password = Password[0] + new string('*', Password.Length - 2) + Password.Substring(Password.Length - 1);
            }
            else if (Password.Length == 2)
            {
                Password = Password[0] + "*";
            }
            else
            {
                Password = "*";
            }
        }
    }

    public void IsAccountEnabledAndAdmin(string csvFilePath)
    {
        using (var reader = new StreamReader(csvFilePath))
        using (var csv = new CsvReader(reader, CultureInfo.InvariantCulture))
        {
            var records = csv.GetRecords<dynamic>();
            foreach (var record in records)
            {
                var row = (IDictionary<string, object>)record;
                var rowUsername = row["SamAccountName"]?.ToString() ?? "";
                rowUsername = rowUsername.ToLower();

                if (this.Username == rowUsername)
                {
                    var enabled = row["enabled"]?.ToString() ?? "";
                    var group = row["Groups"]?.ToString() ?? "";
                    if (group.Contains("Domain Admins"))
                    {
                        this.DomainAdmin = true;
                    }
                    if (enabled == "TRUE" || enabled == "True")
                    {
                        this.Enabled = true;
                    }
                }
            }
        }
        
    }
}

class PasswordHashProcessing
{
    public string NTDS_Path { get; set; }
    public string BrokenHashesPath { get; set; }

    public PasswordHashProcessing(string ntds_path, string brokenHashesPath)
    {
        NTDS_Path = ntds_path;
        BrokenHashesPath = brokenHashesPath;
    }

    public List<UserData> CombineHashes()
    {
        int rawHashCount = 0;
        List<UserData> ntdsHashes = new List<UserData>();
        Dictionary<string, string> brokenHashes = new Dictionary<string, string>();
        int brokenHashesLineNumber = 1;
        int rawNTDSLineNumber = 1;
        List<string> removedUsers = new List<string>();

        foreach (string line in File.ReadLines(BrokenHashesPath))
        {

            if (!line.Contains(":"))
            {
                throw new Exception($"[!] Broken NTDS file is formatted incorrectly (Line: {brokenHashesLineNumber})");
            }
            else
            {
                var parts = line.Trim().Split(":");
                string username = parts[0].ToLower();
                if (!IsADefaultAccount(username))
                {
                    string password = parts[2];
                    brokenHashes[username] = password;
                }
            }
            brokenHashesLineNumber++;

        }


        foreach (string line in File.ReadLines(NTDS_Path))
        {

            rawHashCount++;
            string domain;
            string username = "";


            if (!line.Contains(":"))
            {
                throw new Exception($"[!] Raw NTDS file is formatted incorrectly (Line: {rawNTDSLineNumber})");
            }
            else
            {
                var parts = line.Trim().Split(':');
                string fullUsername = parts[0].ToLower();
                if (!IsADefaultAccount(fullUsername))
                {
                    if (fullUsername.Contains('\\'))
                    {
                        domain = fullUsername.Split('\\')[0];
                        username = fullUsername.Split('\\')[1];
                    }
                    else
                    {
                        domain = "N/A";
                    }
                    string ntlmHash = parts[3];
                    UserData UserDataObj = new UserData(username, ntlmHash, domain);
                    
                    if (brokenHashes.ContainsKey(fullUsername))
                    {
                        if (brokenHashes[fullUsername] == "")
                        {
                            UserDataObj.Password = "**blank**";
                            UserDataObj.Broken = true;
                        }
                        else
                        {
                            UserDataObj.Password = brokenHashes[fullUsername];
                            UserDataObj.Broken = true;
                        }
                    }
                    else
                    {
                        UserDataObj.Password = "<< Not Yet Broken >>";
                        UserDataObj.Broken = false;
                    }

                    ntdsHashes.Add(UserDataObj);
                }
                else
                {
                    removedUsers.Add(fullUsername);
                }
            }
            rawNTDSLineNumber++;
        }

        int ntdsHashesCount = ntdsHashes.Count;
        if (ntdsHashesCount != rawHashCount)
        {
            Console.WriteLine($"[!] Seems to have lost {rawHashCount - ntdsHashesCount} hashes during processes ({String.Join(",", removedUsers)})");
        }
        return ntdsHashes;
    }

    private bool IsADefaultAccount(string username)
    {
        if (!username.Contains('$') && username.Contains('.'))
        {
            return false;
        }
        return true;
    }

    public static int DuplicateCounter(List<string> passwords)
    {
        List<string> passwdList = new List<string>();
        HashSet<string> uniqueDuplicates = new HashSet<string>();

        foreach (string password in passwords)
        {
            //Console.WriteLine(password);
            if (password != "<< Not Yet Broken >>" && password != "**blank**")
            {
                if (passwdList.Contains(password))
                {
                    uniqueDuplicates.Add(password);
                }
                passwdList.Add(password);
            }
        }

        int duplicateCount = uniqueDuplicates.Count;
        return duplicateCount;
    }
}