</div><!-- end .page-wrapper -->

<footer class="site-footer">
    <p>&copy; <?php echo date('Y'); ?> AuthSystem. Built with PHP &amp; MySQL.</p>
</footer>

<script>
    // Toggle between light and dark theme and persist the choice
    var btn = document.getElementById('themeToggle');
    btn.addEventListener('click', function() {
        var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
        if (isDark) {
            document.documentElement.removeAttribute('data-theme');
            localStorage.setItem('theme', 'light');
        } else {
            document.documentElement.setAttribute('data-theme', 'dark');
            localStorage.setItem('theme', 'dark');
        }
    });
</script>

</body>
</html>
