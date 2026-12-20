Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$form = New-Object System.Windows.Forms.Form
$form.Text = 'FENRIR Computer Use Fixture'
$form.Name = 'FenrirComputerUseFixture'
$form.Size = New-Object System.Drawing.Size(720, 560)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $false

$label = New-Object System.Windows.Forms.Label
$label.Text = 'Normal text'
$label.Location = New-Object System.Drawing.Point(20, 20)
$label.Size = New-Object System.Drawing.Size(120, 20)
$form.Controls.Add($label)

$text = New-Object System.Windows.Forms.TextBox
$text.Name = 'FenrirNormalText'
$text.Location = New-Object System.Drawing.Point(150, 18)
$text.Size = New-Object System.Drawing.Size(250, 24)
$form.Controls.Add($text)

$passwordLabel = New-Object System.Windows.Forms.Label
$passwordLabel.Text = 'Password'
$passwordLabel.Location = New-Object System.Drawing.Point(20, 55)
$passwordLabel.Size = New-Object System.Drawing.Size(120, 20)
$form.Controls.Add($passwordLabel)

$password = New-Object System.Windows.Forms.TextBox
$password.Name = 'FenrirPassword'
$password.UseSystemPasswordChar = $true
$password.Location = New-Object System.Drawing.Point(150, 53)
$password.Size = New-Object System.Drawing.Size(250, 24)
$form.Controls.Add($password)

$buttonInvoke = New-Object System.Windows.Forms.Button
$buttonInvoke.Name = 'FenrirInvokeButton'
$buttonInvoke.Text = 'Invoke Test'
$buttonInvoke.Location = New-Object System.Drawing.Point(20, 95)
$buttonInvoke.Size = New-Object System.Drawing.Size(140, 32)
$form.Controls.Add($buttonInvoke)

$buttonInvokeStatus = New-Object System.Windows.Forms.Label
$buttonInvokeStatus.Name = 'FenrirInvokeStatus'
$buttonInvokeStatus.Text = 'Not invoked'
$buttonInvokeStatus.Location = New-Object System.Drawing.Point(170, 102)
$buttonInvokeStatus.Size = New-Object System.Drawing.Size(180, 20)
$form.Controls.Add($buttonInvokeStatus)

$buttonInvoke.Add_Click({
    $buttonInvokeStatus.Text = 'Invoked'
})

$combo = New-Object System.Windows.Forms.ComboBox
$combo.Name = 'FenrirSelection'
$combo.Items.AddRange(@('First', 'Second', 'Third'))
$combo.SelectedIndex = 0
$combo.Location = New-Object System.Drawing.Point(20, 145)
$combo.Size = New-Object System.Drawing.Size(180, 24)
$form.Controls.Add($combo)

$checked = New-Object System.Windows.Forms.CheckBox
$checked.Name = 'FenrirSelectionCheck'
$checked.Text = 'Selection control'
$checked.Location = New-Object System.Drawing.Point(220, 145)
$checked.Size = New-Object System.Drawing.Size(180, 24)
$form.Controls.Add($checked)

$list = New-Object System.Windows.Forms.ListBox
$list.Name = 'FenrirScrollList'
$list.Location = New-Object System.Drawing.Point(20, 185)
$list.Size = New-Object System.Drawing.Size(380, 160)
for ($i = 1; $i -le 100; $i++) {
    $list.Items.Add("Fixture item $i")
}
$form.Controls.Add($list)

$buttonTitle = New-Object System.Windows.Forms.Button
$buttonTitle.Name = 'FenrirChangeTitle'
$buttonTitle.Text = 'Change title'
$buttonTitle.Location = New-Object System.Drawing.Point(420, 185)
$buttonTitle.Size = New-Object System.Drawing.Size(180, 32)
$form.Controls.Add($buttonTitle)

$buttonSize = New-Object System.Windows.Forms.Button
$buttonSize.Name = 'FenrirChangeSize'
$buttonSize.Text = 'Change size'
$buttonSize.Location = New-Object System.Drawing.Point(420, 225)
$buttonSize.Size = New-Object System.Drawing.Size(180, 32)
$form.Controls.Add($buttonSize)

$buttonSecond = New-Object System.Windows.Forms.Button
$buttonSecond.Name = 'FenrirOpenSecondWindow'
$buttonSecond.Text = 'Open second window'
$buttonSecond.Location = New-Object System.Drawing.Point(420, 265)
$buttonSecond.Size = New-Object System.Drawing.Size(180, 32)
$form.Controls.Add($buttonSecond)

$secondWindow = $null
$buttonSecond.Add_Click({
    if ($null -ne $secondWindow -and -not $secondWindow.IsDisposed) {
        $secondWindow.Close()
        $secondWindow = $null
    }
    $secondWindow = New-Object System.Windows.Forms.Form
    $secondWindow.Text = 'FENRIR Fixture Second Window'
    $secondWindow.Name = 'FenrirFixtureSecondWindow'
    $secondWindow.Size = New-Object System.Drawing.Size(420, 260)
    $secondWindow.StartPosition = 'CenterScreen'
    $secondLabel = New-Object System.Windows.Forms.Label
    $secondLabel.Name = 'FenrirSecondWindowLabel'
    $secondLabel.Text = 'Second window'
    $secondLabel.Location = New-Object System.Drawing.Point(20, 20)
    $secondLabel.Size = New-Object System.Drawing.Size(240, 20)
    $secondWindow.Controls.Add($secondLabel)
    $secondWindow.Show()
})

$buttonTitle.Add_Click({
    $form.Text = 'FENRIR Computer Use Fixture / Changed Title'
})

$buttonSize.Add_Click({
    $form.Size = New-Object System.Drawing.Size(820, 620)
})

$form.Add_FormClosing({
    if ($null -ne $secondWindow -and -not $secondWindow.IsDisposed) {
        $secondWindow.Close()
    }
})

[void]$form.ShowDialog()
